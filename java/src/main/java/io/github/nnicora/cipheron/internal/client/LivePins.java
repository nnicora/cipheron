package io.github.nnicora.cipheron.internal.client;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.BiConsumer;

/**
 * The pins directory's re-read while the client runs ({@code internal/client/livepins.go}), which fails closed (deep
 * revision 2026-12-10, CL-4):
 * <ul>
 *   <li>an update that cannot be read in full, or holds anything the first read would have refused, is not applied:
 *       the pins in force stay, and the observer is told {@code pins_reload_failed} with profile "", once per distinct
 *       failure;
 *   <li>a profile whose {@code .fingerprint} or {@code .contextDigest} file disappears keeps the pins it had — a pin
 *       is never dropped by an update, which would widen a pinned profile to "no pin" — and the observer is told
 *       {@code pins_reload_failed} with the profile, once;
 *   <li>a profile's fingerprint never changes (the profile's identity does not): an update that pins another
 *       fingerprint for a profile already pinned is not applied (a re-created profile needs a new client).
 * </ul>
 * The options' pins are fixed: they are part of every set, and the directory adds digests beside them, never takes
 * them away.
 */
final class LivePins {
    static final String KIND = "pins_reload_failed";

    private final Path dir;
    private final Map<String, String> inlineFps;
    private final Map<String, List<String>> inlineCtx;
    private final Map<String, List<String>> writers;
    private final BiConsumer<String, String> tell;

    private PinsDir.Pins last; // the last read applied, with the profiles kept in it
    private String lastFailure; // the last failure reported (null: none), so one failure is reported once
    private String lastKept = ""; // the files last reported kept

    /**
     * @param dir the pins directory, absolute
     * @param first the read the client was built with
     * @param tell the observer, told (profile, {@link #KIND})
     */
    LivePins(Path dir, PinsDir.Pins first, Map<String, String> inlineFps, Map<String, List<String>> inlineCtx,
            Map<String, List<String>> writers, BiConsumer<String, String> tell) {
        this.dir = dir;
        this.last = first;
        this.inlineFps = Map.copyOf(inlineFps);
        this.inlineCtx = Map.copyOf(inlineCtx);
        this.writers = Map.copyOf(writers);
        this.tell = tell;
    }

    /**
     * Reads the directory again: the pin set to put in force, or null when a Kubernetes volume's {@code ..data} did
     * not move (its content did not change). An update that is not applied throws, reported first.
     */
    synchronized PinSet reload() throws IOException {
        if (last.target() != null) {
            try {
                if (Files.readSymbolicLink(dir.resolve(PinsDir.KUBE_DATA_LINK)).toString().equals(last.target())) {
                    return null;
                }
            } catch (IOException | UnsupportedOperationException e) {
                // Read again below, which reports what is wrong.
            }
        }
        PinsDir.Pins d;
        List<String> kept = new ArrayList<>();
        PinSet next;
        try {
            d = PinsDir.read(dir);
            Map<String, String> fps = new TreeMap<>(d.fingerprints());
            Map<String, List<String>> ctx = new TreeMap<>(d.context());
            for (Map.Entry<String, String> e : last.fingerprints().entrySet()) {
                String now = fps.get(e.getKey());
                if (now == null) {
                    fps.put(e.getKey(), e.getValue());
                    kept.add(e.getKey() + PinsDir.FINGERPRINT_SUFFIX);
                } else if (!now.equals(e.getValue())) {
                    throw new IOException("pins directory " + dir + ": " + e.getKey() + PinsDir.FINGERPRINT_SUFFIX
                            + " pins \"" + now + "\", not the fingerprint in force (" + e.getValue() + "): a profile's "
                            + "identity never changes, so the update is not applied (a re-created profile needs a new "
                            + "client)");
                }
            }
            for (Map.Entry<String, List<String>> e : last.context().entrySet()) {
                if (!ctx.containsKey(e.getKey())) {
                    ctx.put(e.getKey(), e.getValue());
                    kept.add(e.getKey() + PinsDir.CONTEXT_DIGEST_SUFFIX);
                }
            }
            kept.sort(null);
            next = judge(fps, ctx);
            d = new PinsDir.Pins(Map.copyOf(fps), Map.copyOf(ctx), d.target());
        } catch (IOException | RuntimeException e) {
            String msg = String.valueOf(e.getMessage());
            if (!msg.equals(lastFailure)) {
                lastFailure = msg;
                tell.accept("", KIND);
            }
            throw e instanceof IOException io ? io : new IOException(msg, e);
        }
        lastFailure = null;
        String k = String.join(",", kept);
        if (!k.equals(lastKept)) {
            lastKept = k;
            Set<String> told = new LinkedHashSet<>();
            for (String file : kept) {
                String profile = file.endsWith(PinsDir.FINGERPRINT_SUFFIX)
                        ? file.substring(0, file.length() - PinsDir.FINGERPRINT_SUFFIX.length())
                        : file.substring(0, file.length() - PinsDir.CONTEXT_DIGEST_SUFFIX.length());
                if (told.add(profile)) {
                    tell.accept(profile, KIND);
                }
            }
        }
        last = d;
        return next;
    }

    /**
     * The first read's judgment over the options' pins and the directory's: a profile pinned by an option to another
     * fingerprint is refused, the options' key-context digests are joined by the directory's, at most
     * {@link Plan#MAX_CONTEXT_PINS} per profile.
     */
    private PinSet judge(Map<String, String> fps, Map<String, List<String>> ctx) throws IOException {
        List<String> errs = new ArrayList<>();
        Map<String, String> outFps = new TreeMap<>(inlineFps);
        fps.forEach((profile, fp) -> {
            String inline = inlineFps.get(profile);
            if (inline != null && !inline.equals(fp)) {
                errs.add("profile \"" + profile + "\" is pinned to two fingerprints (an option's, and "
                        + profile + PinsDir.FINGERPRINT_SUFFIX + "'s)");
            }
            outFps.put(profile, fp);
        });
        Map<String, List<String>> outCtx = new TreeMap<>(inlineCtx);
        ctx.forEach((profile, ds) -> {
            List<String> joined = new ArrayList<>(outCtx.getOrDefault(profile, List.of()));
            ds.stream().filter(x -> !joined.contains(x)).forEach(joined::add);
            if (joined.size() > Plan.MAX_CONTEXT_PINS) {
                errs.add(profile + PinsDir.CONTEXT_DIGEST_SUFFIX + ": profile \"" + profile + "\" is pinned to "
                        + joined.size() + " key-context digests; at most " + Plan.MAX_CONTEXT_PINS);
            }
            outCtx.put(profile, List.copyOf(joined));
        });
        if (!errs.isEmpty()) {
            throw new IOException("pins directory " + dir + ": " + String.join("; ", errs));
        }
        return new PinSet(outFps, outCtx, writers);
    }
}
