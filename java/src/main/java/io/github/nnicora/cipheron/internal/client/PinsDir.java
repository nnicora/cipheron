package io.github.nnicora.cipheron.internal.client;

import io.github.nnicora.cipheron.internal.wire.Grammar;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotLinkException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The pins directory ({@code CIPHERON_PINS_DIR}, {@code pinsDir}): {@code <profile>.fingerprint} holds a profile's
 * fingerprint, {@code <profile>.contextDigest} its key-context digests, one per line. A Kubernetes volume is read
 * through its {@code ..data} link, so an update is seen whole ({@code internal/client/env.go}, {@code livepins.go}).
 */
public final class PinsDir {
    public static final String FINGERPRINT_SUFFIX = ".fingerprint";
    public static final String CONTEXT_DIGEST_SUFFIX = ".contextDigest";
    static final int MAX_PIN_FILE_BYTES = 256;
    static final int MAX_CONTEXT_PIN_FILE_BYTES = Plan.MAX_CONTEXT_PINS * MAX_PIN_FILE_BYTES;
    static final int MAX_PIN_FILES = 4096;
    static final String KUBE_DATA_LINK = "..data";

    private PinsDir() {}

    /**
     * The pins a directory holds.
     *
     * @param fingerprints profile → fingerprint
     * @param context profile → key-context digests
     * @param target the volume's timestamped directory read, or null for a plain directory
     */
    public record Pins(Map<String, String> fingerprints, Map<String, List<String>> context, String target) {}

    /**
     * Reads {@code dir}: refused unless it is absolute, safe to trust — it and every directory above it, as written and
     * as resolved ({@link SafeFiles#checkDirectory}, deep revision 2026-12-10, CL-6) — and holds only pin files of their
     * form: {@code <profile>} a profile name, a fingerprint file one fingerprint, a key-context file one digest per line.
     */
    public static Pins read(Path dir) throws IOException {
        if (!dir.isAbsolute()) {
            throw new IOException("CIPHERON_PINS_DIR=\"" + dir + "\": an absolute path");
        }
        Path from = dir.normalize();
        String target = null;
        try {
            Path t = Files.readSymbolicLink(from.resolve(KUBE_DATA_LINK));
            String name = t.toString();
            if (!name.startsWith("..") || name.contains("/") || name.equals("..") || name.equals(KUBE_DATA_LINK)) {
                throw new IOException("pins directory " + dir + ": ..data leads to \"" + name + "\", not to a "
                        + "timestamped directory of the volume itself");
            }
            target = name;
            from = from.resolve(name);
        } catch (NoSuchFileException | NotLinkException e) {
            // A plain directory.
        }
        try {
            SafeFiles.checkDirectory(from, true);
        } catch (IOException e) {
            throw new IOException("pins directory " + dir + ": the pins are read from " + from + ": " + e.getMessage(),
                    e);
        }
        Map<String, String> fps = new TreeMap<>();
        Map<String, List<String>> ctx = new TreeMap<>();
        Set<String> names = new TreeSet<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(from)) {
            for (Path p : ds) {
                names.add(p.getFileName().toString());
                if (names.size() > MAX_PIN_FILES) {
                    throw new IOException("pins directory " + dir + " holds more than " + MAX_PIN_FILES + " entries");
                }
            }
        }
        List<String> errs = new ArrayList<>();
        for (String name : names) {
            if (name.startsWith("..")) {
                continue;
            }
            boolean fp = name.endsWith(FINGERPRINT_SUFFIX);
            boolean cd = name.endsWith(CONTEXT_DIGEST_SUFFIX);
            if (!fp && !cd) {
                errs.add("\"" + name + "\" is neither <profile>" + FINGERPRINT_SUFFIX + " nor <profile>"
                        + CONTEXT_DIGEST_SUFFIX);
                continue;
            }
            String profile = name.substring(0, name.length() - (fp ? FINGERPRINT_SUFFIX : CONTEXT_DIGEST_SUFFIX).length());
            if (profile.isEmpty()) {
                errs.add("\"" + name + "\" names no profile");
                continue;
            }
            if (!Grammar.validProfile(profile)) {
                errs.add("\"" + name + "\": \"" + profile + "\" is not a profile name");
                continue;
            }
            String content;
            try {
                content = new String(SafeFiles.readPublic(from.resolve(name), "cipheron pin",
                        fp ? MAX_PIN_FILE_BYTES : MAX_CONTEXT_PIN_FILE_BYTES), StandardCharsets.UTF_8).strip();
            } catch (IOException e) {
                errs.add(e.getMessage());
                continue;
            }
            if (fp) {
                if (!Grammar.validFingerprint(content)) {
                    errs.add(name + " is not a fingerprint (sha256: and 64 lowercase hex digits, as `cipheron keygen` "
                            + "prints it)");
                    continue;
                }
                fps.put(profile, content);
                continue;
            }
            List<String> ds = new ArrayList<>();
            for (String line : content.split("\n")) {
                line = line.strip();
                if (line.isEmpty()) {
                    continue;
                }
                if (!Grammar.validFingerprint(line)) {
                    errs.add(name + " is not a key-context digest per line (sha256: and 64 lowercase hex digits)");
                    ds = null;
                    break;
                }
                ds.add(line);
            }
            if (ds != null && ds.isEmpty()) {
                errs.add(name + " holds no key-context digest");
            } else if (ds != null) {
                ctx.put(profile, List.copyOf(ds));
            }
        }
        if (!errs.isEmpty()) {
            throw new IOException("pins directory " + dir + ": " + String.join("; ", errs));
        }
        return new Pins(Map.copyOf(fps), Map.copyOf(ctx), target);
    }

    /**
     * Checked reads of the files a client trusts, Go's {@code internal/secpath} ({@code ReadFile}, {@code
     * CheckDirectory}) with its file kinds, rules and refusals, word for word: only root and this process's user can
     * replace them. A file is only as safe as every directory on its way from the root — whoever can write ANY
     * directory on that path can rename the next component away and put their own in its place — so every directory
     * from "/" down is owned by root or this process's user (compared by uid, never by user name: deep revision
     * 2026-12-10, CL-5 — a uid with no passwd entry, as OpenShift runs pods with, has none) and is writable by nobody
     * else unless it is sticky (as /tmp is). The path is checked as written and as resolved, one link at a time as the
     * kernel resolves it: the directory holding each link met, with every directory above it, is held to the same
     * rule, and a link in a directory others can write must be owned by root or this user.
     */
    public static final class SafeFiles {
        /** The most symbolic links a resolution follows (Linux MAXSYMLINKS). */
        static final int MAX_LINKS = 40;
        private static final int STICKY = 01000;
        /** Every refusal opens with it ({@code secpath.ErrUnsafe}). */
        private static final String UNSAFE = "unsafe path: ";
        /** A file larger than its bound is refused with it ({@code secpath.ErrTooLarge}). */
        private static final String TOO_LARGE = "file too large: ";

        private SafeFiles() {}

        /**
         * This process's uid. The JDK runs as one uid (a setuid launcher is not supported), so the real uid
         * {@code UnixSystem} answers is the effective one the kernel checks files against.
         */
        static long selfUid() {
            return Self.UID;
        }

        private static final class Self {
            static final long UID = new com.sun.security.auth.module.UnixSystem().getUid();
        }

        /** Why an owner of {@code uid} is not trusted, or null when it is root or this process's uid. */
        static String ownerRefused(long uid) {
            if (uid == 0 || uid == selfUid()) {
                return null;
            }
            return "owned by uid " + uid + ", neither root nor this process's uid " + selfUid();
        }

        /**
         * Checks {@code dir} and every directory above it, as written and as resolved, and the directory holding each
         * symbolic link the resolution follows (with every directory above it). With {@code strictLeaf}, {@code dir}
         * itself must not be writable by its group or others even when sticky, and must not be a symbolic link
         * ({@code secpath.CheckDirectory}).
         */
        static void checkDirectory(Path dir, boolean strictLeaf) throws IOException {
            if (!dir.isAbsolute()) {
                throw new IOException(UNSAFE + dir + " is not an absolute path");
            }
            dir = dir.normalize();
            walk(dir, strictLeaf);
            Resolved r;
            try {
                r = resolveLinks(dir);
            } catch (IOException e) {
                throw new IOException(UNSAFE + e.getMessage(), e);
            }
            walkHolders(r.holders);
            if (!r.path.equals(dir)) {
                walk(r.path, strictLeaf);
            }
        }

        /**
         * A file anyone may read but only its owner change — a certificate chain, a CA bundle, a pin: no group-write
         * and no other-write ({@code secpath.Public}). {@code what} names it in every refusal ("cipheron CA file").
         */
        public static byte[] readPublic(Path file, String what, int max) throws IOException {
            return read(file, what, false, max);
        }

        /**
         * A secret — a TLS private key, a request key: no group-write and no bit for others, 0400, 0440, 0600 or 0640,
         * with one hard link ({@code secpath.Private}). {@code what} names it in every refusal. The caller wipes the
         * bytes.
         */
        public static byte[] readPrivate(Path file, String what, int max) throws IOException {
            return read(file, what, true, max);
        }

        /**
         * Reads {@code file} ({@code secpath.ReadFile}) once its path is checked — absolute; resolved one link at a
         * time; the directory it is written in, each holder of a link on its way and the directory it resolves into,
         * each with every directory above it ({@link #checkDirectory}, a sticky directory accepted) — and the resolved
         * file is: a regular file (never a link), owned by root or this user, with the bits its kind allows, one hard
         * link when it is private or its directory is shared. At most {@code max} bytes are read — never more,
         * whatever size the file reported — and a file replaced while it was read is refused.
         */
        private static byte[] read(Path file, String what, boolean secret, int max) throws IOException {
            if (!file.isAbsolute()) {
                throw new IOException(UNSAFE + what + " \"" + file + "\": the path must be absolute");
            }
            Resolved r;
            try {
                r = resolveLinks(file);
            } catch (IOException e) {
                throw new IOException(what + ": " + e.getMessage(), e);
            }
            Path resolved = r.path;
            Path parent = resolved.getParent();
            boolean shared;
            try {
                // The directory the path is written in decides who can re-point a link at its end (a Kubernetes
                // volume's key -> ..data/key); the directory holding every other link met on the way decides who can
                // re-point that link; the resolved file's directory decides who can replace the file.
                Path written = file.normalize().getParent();
                if (written != null && !written.equals(parent)) {
                    checkDirectory(written, false);
                }
                walkHolders(r.holders);
                checkDirectory(parent, false);
                shared = (mode(lstat(parent, true)) & 022) != 0;
            } catch (IOException e) {
                throw new IOException(what + " " + file + ": " + e.getMessage(), e);
            }
            Map<String, Object> a = leaf(resolved, what);
            if (Boolean.TRUE.equals(a.get("isSymbolicLink"))) {
                throw new IOException(UNSAFE + what + " " + file + " resolves to a symbolic link");
            }
            if (!Boolean.TRUE.equals(a.get("isRegularFile"))) {
                throw new IOException(UNSAFE + what + " " + file + " is not a regular file");
            }
            String why = ownerRefused(uid(a));
            if (why != null) {
                throw new IOException(UNSAFE + what + " " + file + " is " + why);
            }
            long nlink = ((Number) a.get("nlink")).longValue();
            if ((secret || shared) && nlink > 1) {
                throw new IOException(UNSAFE + what + " " + file + " has " + nlink + " hard links: it must have one, "
                        + "because it is a private file or its directory is writable by its group or by others");
            }
            int perm = mode(a) & 0777;
            if (secret && (perm & 027) != 0) {
                throw new IOException(UNSAFE + what + " " + file + " has mode " + modeString(perm) + ": it must not be "
                        + "writable by its group nor readable or writable by others (0400, 0440, 0600 or 0640)");
            }
            if (!secret && (perm & 022) != 0) {
                throw new IOException(UNSAFE + what + " " + file + " has mode " + modeString(perm) + ": it must not be "
                        + "writable by its group or by others (0444, 0644 or stricter)");
            }
            byte[] b;
            try (InputStream in = Files.newInputStream(resolved, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                b = in.readNBytes(max + 1);
            } catch (IOException e) {
                throw new IOException(what + ": " + e.getMessage(), e);
            }
            if (b.length > max) {
                Arrays.fill(b, (byte) 0);
                throw new IOException(TOO_LARGE + what + " " + file + " is larger than " + max + " bytes");
            }
            if (!Objects.equals(a.get("fileKey"), leaf(resolved, what).get("fileKey"))) {
                Arrays.fill(b, (byte) 0);
                throw new IOException(UNSAFE + what + " " + file + " was replaced while it was read");
            }
            return b;
        }

        /** The resolved file's attributes; a failure names the file's kind first, as Go's open of it does. */
        private static Map<String, Object> leaf(Path resolved, String what) throws IOException {
            try {
                return lstat(resolved, false);
            } catch (IOException e) {
                throw new IOException(what + ": " + e.getMessage(), e);
            }
        }

        /** {@code dir}'s every prefix ("/", "/a", "/a/b" ... dir), each checked; the last as the leaf. */
        private static void walk(Path dir, boolean strictLeaf) throws IOException {
            List<Path> ps = new ArrayList<>();
            for (Path p = dir; p != null; p = p.getParent()) {
                ps.add(0, p);
            }
            for (int i = 0; i < ps.size(); i++) {
                checkOne(ps.get(i), i == ps.size() - 1, strictLeaf);
            }
        }

        private static void walkHolders(List<Path> holders) throws IOException {
            for (Path h : holders) {
                try {
                    walk(h, false);
                } catch (IOException e) {
                    throw new IOException(e.getMessage() + " (it holds a symbolic link on the path)", e);
                }
            }
        }

        private static void checkOne(Path p, boolean leaf, boolean strictLeaf) throws IOException {
            Map<String, Object> a = lstat(p, true);
            if (Boolean.TRUE.equals(a.get("isSymbolicLink"))) {
                if (leaf && strictLeaf) {
                    throw new IOException(UNSAFE + p + " is a symbolic link");
                }
                return; // who can replace it is decided by the directory holding it; where it leads, on the resolution
            }
            if (!Boolean.TRUE.equals(a.get("isDirectory"))) {
                throw new IOException(UNSAFE + p + " is not a directory");
            }
            String why = ownerRefused(uid(a));
            if (why != null) {
                throw new IOException(UNSAFE + p + " is " + why);
            }
            int mode = mode(a);
            if ((mode & 022) == 0) {
                return;
            }
            String perm = modeString(mode & 0777);
            if (leaf && strictLeaf) {
                throw new IOException(UNSAFE + p + " is writable by its group or by others (mode " + perm + "); make it "
                        + "0755 or stricter");
            }
            if ((mode & STICKY) == 0) {
                throw new IOException(UNSAFE + p + " is writable by its group or by others (mode " + perm + ") without "
                        + "the sticky bit: anyone who can write it can rename what is below it and put their own in its "
                        + "place");
            }
        }

        private record Resolved(Path path, List<Path> holders) {}

        /**
         * Resolves the absolute path {@code p} as the kernel does, one component at a time, and returns it with every
         * directory (resolved, once each) holding a symbolic link the resolution followed. More than
         * {@link #MAX_LINKS} links (a loop included) is refused, as the kernel refuses it (ELOOP).
         */
        private static Resolved resolveLinks(Path p) throws IOException {
            Path cur = p.getRoot();
            List<String> rest = new ArrayList<>();
            for (Path c : p) {
                rest.add(c.toString());
            }
            List<Path> holders = new ArrayList<>();
            int links = 0;
            while (!rest.isEmpty()) {
                String comp = rest.remove(0);
                if (comp.isEmpty() || comp.equals(".")) {
                    continue;
                }
                if (comp.equals("..")) {
                    cur = cur.getParent() == null ? cur : cur.getParent(); // cur has no link on it
                    continue;
                }
                Path next = cur.resolve(comp);
                Map<String, Object> a = lstat(next, false);
                if (!Boolean.TRUE.equals(a.get("isSymbolicLink"))) {
                    cur = next;
                    continue;
                }
                if (++links > MAX_LINKS) {
                    throw new IOException("resolve " + p + ": too many levels of symbolic links");
                }
                long owner = uid(a);
                int holderMode = mode(lstat(cur, true));
                if ((holderMode & 022) != 0 && ownerRefused(owner) != null) {
                    throw new IOException(UNSAFE + "the symbolic link " + next + " is owned by uid " + owner + ", neither "
                            + "root nor this process's uid " + selfUid() + ", and " + cur + ", which holds it, is "
                            + "writable by its group or by others (mode " + modeString(holderMode & 0777) + "): anyone "
                            + "who can write there can plant a link of their own");
                }
                Path target = Files.readSymbolicLink(next);
                if (target.toString().isEmpty()) {
                    throw new IOException("readlink " + next + ": no such file or directory");
                }
                if (!holders.contains(cur)) {
                    holders.add(cur);
                }
                if (target.isAbsolute()) {
                    cur = target.getRoot();
                }
                List<String> more = new ArrayList<>();
                for (Path c : target) {
                    more.add(c.toString());
                }
                rest.addAll(0, more);
            }
            return new Resolved(cur, holders);
        }

        /**
         * {@code p}'s attributes, the link itself when it is one (Go's {@code os.Lstat}); a failure as Go words it
         * ("lstat /a: no such file or directory"), after {@link #UNSAFE} where Go's {@code checkOne} puts it.
         */
        private static Map<String, Object> lstat(Path p, boolean unsafe) throws IOException {
            try {
                return Files.readAttributes(p, "unix:*", LinkOption.NOFOLLOW_LINKS);
            } catch (UnsupportedOperationException | IllegalArgumentException e) {
                throw new IOException(p + ": the file system has no POSIX owners and permissions to check", e);
            } catch (NoSuchFileException e) {
                throw new IOException((unsafe ? UNSAFE : "") + "lstat " + p + ": no such file or directory", e);
            } catch (AccessDeniedException e) {
                throw new IOException((unsafe ? UNSAFE : "") + "lstat " + p + ": permission denied", e);
            } catch (FileSystemException e) {
                throw new IOException((unsafe ? UNSAFE : "") + "lstat " + p + ": " + e.getReason(), e);
            }
        }

        /** The permission bits as Go prints an {@code fs.FileMode} holding only them: "-rwxr-x---". */
        static String modeString(int perm) {
            StringBuilder b = new StringBuilder("-");
            String rwx = "rwxrwxrwx";
            for (int i = 0; i < 9; i++) {
                b.append((perm & (1 << (8 - i))) != 0 ? rwx.charAt(i) : '-');
            }
            return b.toString();
        }

        private static long uid(Map<String, Object> a) {
            return Integer.toUnsignedLong((Integer) a.get("uid"));
        }

        private static int mode(Map<String, Object> a) {
            return (Integer) a.get("mode");
        }
    }
}
