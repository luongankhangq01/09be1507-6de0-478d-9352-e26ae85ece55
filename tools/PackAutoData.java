import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Offline build tool that reads local-source/ module definitions (gitignored),
 * encrypts them with ChaCha20, signs them with a local RSA-2048 private key
 * (private-keys/, gitignored), and emits static JSON + binary payloads into site/.
 *
 * Private keys and plaintext local-source/ files are NEVER published to site/ or Git.
 */
public final class PackAutoData {
    private static final int BUNDLE_MAGIC = 0x41564748; // "AVGH"
    private static final short SCHEMA_VERSION = 1;
    private static final int CONFIG_MAGIC = 0x41564347; // "AVCG"
    private static final int MODULE_MAGIC = 0x41564D31; // "AVM1"
    private static final SecureRandom RNG = new SecureRandom();

    public static void main(final String[] args) throws Exception {
        boolean printClientKeys = false;
        File rootDir = new File(".");
        for (int i = 0; i < args.length; ++i) {
            if ("--print-client-keys".equals(args[i])) {
                printClientKeys = true;
            }
            else if ("--root".equals(args[i]) && i + 1 < args.length) {
                rootDir = new File(args[++i]);
            }
        }

        final File localDir = new File(rootDir, "local-source");
        final File keysDir = new File(rootDir, "private-keys");
        final File siteDir = new File(rootDir, "site");
        final File apiDir = new File(siteDir, "api/v1");
        final File modDir = new File(apiDir, "modules");
        modDir.mkdirs();

        final File rsaPrivFile = new File(keysDir, "rsa_private.der");
        final File rsaPubFile = new File(keysDir, "rsa_public.der");
        final File encKeyFile = new File(keysDir, "data_enc.key");
        final boolean generatedNewKeys = !rsaPrivFile.isFile() || !rsaPubFile.isFile() || !encKeyFile.isFile();

        final KeyPair rsaKeys = loadOrCreateRsaKeyPair(rsaPrivFile, rsaPubFile);
        final byte[] encKey = loadOrCreateSymmetricKey(encKeyFile);
        final RSAPublicKey rsaPub = (RSAPublicKey) rsaKeys.getPublic();
        final PrivateKey rsaPriv = rsaKeys.getPrivate();
        final byte[] pubModulus256 = toFixedBytes(rsaPub.getModulus().toByteArray(), 256);

        final Properties coreProps = loadProps(new File(localDir, "core.properties"));
        final Properties farmProps = loadProps(new File(localDir, "farm.properties"));
        final Properties fishProps = loadProps(new File(localDir, "fish.properties"));
        final Properties kcxProps = loadProps(new File(localDir, "kcx.properties"));

        final byte[] corePlain = encodeCore(coreProps);
        final byte[] farmPlain = encodeFarm(farmProps);
        final byte[] fishPlain = encodeFish(fishProps);
        final byte[] kcxPlain = encodeKcx(kcxProps);
        final byte[] combinedConfigPlain = encodeCombinedConfig(coreProps, farmProps, fishProps, kcxProps);

        final long nowMs = System.currentTimeMillis();
        final String nowIso = Instant.ofEpochMilli(nowMs).toString();
        final String bundleVersion = toHex(sha256(combinedConfigPlain)).substring(0, 16);

        final Map<String, byte[]> modulesPlain = new LinkedHashMap<String, byte[]>();
        modulesPlain.put("core", corePlain);
        modulesPlain.put("farm", farmPlain);
        modulesPlain.put("fish", fishPlain);
        modulesPlain.put("kcx", kcxPlain);

        final Map<String, ModuleMeta> moduleMetas = new LinkedHashMap<String, ModuleMeta>();
        for (final Map.Entry<String, byte[]> e : modulesPlain.entrySet()) {
            final String modName = e.getKey();
            final byte[] modPlain = e.getValue();
            final byte[] nonce = randomBytes(12);
            final byte[] cipher = chacha20Xor(encKey, nonce, 1, modPlain);

            final ByteArrayOutputStream signedBaos = new ByteArrayOutputStream();
            final DataOutputStream signedDos = new DataOutputStream(signedBaos);
            signedDos.writeInt(MODULE_MAGIC);
            signedDos.writeUTF(modName);
            signedDos.writeUTF(bundleVersion);
            signedDos.writeLong(nowMs);
            signedDos.write(nonce);
            signedDos.writeInt(cipher.length);
            signedDos.write(cipher);
            signedDos.flush();
            final byte[] signedBytes = signedBaos.toByteArray();
            final byte[] modSha = sha256(signedBytes);
            final byte[] modSig = signRsaSha256(rsaPriv, signedBytes);

            final ByteArrayOutputStream binBaos = new ByteArrayOutputStream();
            final DataOutputStream binDos = new DataOutputStream(binBaos);
            binDos.write(signedBytes);
            binDos.write(modSha);
            binDos.writeShort(modSig.length);
            binDos.write(modSig);
            binDos.flush();
            writeFile(new File(modDir, modName + ".bin"), binBaos.toByteArray());

            final String modJson = "{\n"
                    + "  \"module\": \"" + modName + "\",\n"
                    + "  \"version\": \"" + bundleVersion + "\",\n"
                    + "  \"timestampMs\": " + nowMs + ",\n"
                    + "  \"timestampIso\": \"" + nowIso + "\",\n"
                    + "  \"algorithm\": \"ChaCha20+SHA256+RSA2048\",\n"
                    + "  \"nonceB64\": \"" + Base64.getEncoder().encodeToString(nonce) + "\",\n"
                    + "  \"sha256\": \"" + toHex(modSha) + "\",\n"
                    + "  \"payloadSize\": " + cipher.length + ",\n"
                    + "  \"payloadB64\": \"" + Base64.getEncoder().encodeToString(cipher) + "\",\n"
                    + "  \"signatureB64\": \"" + Base64.getEncoder().encodeToString(modSig) + "\"\n"
                    + "}\n";
            writeFile(new File(modDir, modName + ".json"), modJson.getBytes(StandardCharsets.UTF_8));
            moduleMetas.put(modName, new ModuleMeta(modName, toHex(modSha), cipher.length, Base64.getEncoder().encodeToString(modSig)));
        }

        // Build complete encrypted startup GET package: site/api/v1/auto-bundle.bin
        final byte[] bundleNonce = randomBytes(12);
        final byte[] bundleCipher = chacha20Xor(encKey, bundleNonce, 1, combinedConfigPlain);

        final ByteArrayOutputStream bundleHeaderBaos = new ByteArrayOutputStream();
        final DataOutputStream bhDos = new DataOutputStream(bundleHeaderBaos);
        bhDos.writeInt(BUNDLE_MAGIC);
        bhDos.writeShort(SCHEMA_VERSION);
        bhDos.writeUTF(bundleVersion);
        bhDos.writeLong(nowMs);
        bhDos.writeShort(modulesPlain.size());
        bhDos.write(bundleNonce);
        bhDos.writeInt(bundleCipher.length);
        bhDos.write(bundleCipher);
        bhDos.flush();
        final byte[] bundleSignedBytes = bundleHeaderBaos.toByteArray();
        final byte[] bundleSha = sha256(bundleSignedBytes);
        final byte[] bundleSig = signRsaSha256(rsaPriv, bundleSignedBytes);

        final ByteArrayOutputStream finalBinBaos = new ByteArrayOutputStream();
        final DataOutputStream fbDos = new DataOutputStream(finalBinBaos);
        fbDos.write(bundleSignedBytes);
        fbDos.write(bundleSha);
        fbDos.writeShort(bundleSig.length);
        fbDos.write(bundleSig);
        fbDos.flush();
        final byte[] finalBin = finalBinBaos.toByteArray();
        writeFile(new File(apiDir, "auto-bundle.bin"), finalBin);

        final String bundleJson = "{\n"
                + "  \"schemaVersion\": " + SCHEMA_VERSION + ",\n"
                + "  \"version\": \"" + bundleVersion + "\",\n"
                + "  \"timestampMs\": " + nowMs + ",\n"
                + "  \"timestampIso\": \"" + nowIso + "\",\n"
                + "  \"algorithm\": \"ChaCha20+SHA256+RSA2048\",\n"
                + "  \"nonceB64\": \"" + Base64.getEncoder().encodeToString(bundleNonce) + "\",\n"
                + "  \"sha256\": \"" + toHex(bundleSha) + "\",\n"
                + "  \"cipherLen\": " + bundleCipher.length + ",\n"
                + "  \"payloadB64\": \"" + Base64.getEncoder().encodeToString(bundleCipher) + "\",\n"
                + "  \"signatureB64\": \"" + Base64.getEncoder().encodeToString(bundleSig) + "\",\n"
                + "  \"note\": \"Static GitHub Pages payload. Authenticity verified offline via RSA-2048 public key in client; GitHub Pages performs no server-side license authentication.\"\n"
                + "}\n";
        writeFile(new File(apiDir, "bundle.json"), bundleJson.getBytes(StandardCharsets.UTF_8));

        final StringBuilder modsJson = new StringBuilder();
        modsJson.append("{\n");
        int idx = 0;
        for (final ModuleMeta mm : moduleMetas.values()) {
            modsJson.append("    \"").append(mm.name).append("\": {\n")
                    .append("      \"json\": \"modules/").append(mm.name).append(".json\",\n")
                    .append("      \"binary\": \"modules/").append(mm.name).append(".bin\",\n")
                    .append("      \"sha256\": \"").append(mm.sha256).append("\",\n")
                    .append("      \"cipherSize\": ").append(mm.size).append(",\n")
                    .append("      \"signatureB64\": \"").append(mm.sigB64).append("\"\n")
                    .append("    }").append((++idx < moduleMetas.size()) ? ",\n" : "\n");
        }
        modsJson.append("  }");

        final String manifestJson = "{\n"
                + "  \"schemaVersion\": " + SCHEMA_VERSION + ",\n"
                + "  \"version\": \"" + bundleVersion + "\",\n"
                + "  \"timestampMs\": " + nowMs + ",\n"
                + "  \"timestampIso\": \"" + nowIso + "\",\n"
                + "  \"hosting\": \"GitHub Pages static HTTP GET only (no server-side license authentication)\",\n"
                + "  \"autoBundleBinary\": \"api/v1/auto-bundle.bin\",\n"
                + "  \"autoBundleJson\": \"api/v1/bundle.json\",\n"
                + "  \"autoBundleBytes\": " + finalBin.length + ",\n"
                + "  \"autoBundleSha256\": \"" + toHex(bundleSha) + "\",\n"
                + "  \"autoBundleSignatureB64\": \"" + Base64.getEncoder().encodeToString(bundleSig) + "\",\n"
                + "  \"rsaPublicKeySha256\": \"" + toHex(sha256(pubModulus256)) + "\",\n"
                + "  \"modules\": " + modsJson.toString() + "\n"
                + "}\n";
        writeFile(new File(apiDir, "manifest.json"), manifestJson.getBytes(StandardCharsets.UTF_8));

        System.out.println("[PackAutoData] Built encrypted static site in " + apiDir.getPath());
        System.out.println("  version=" + bundleVersion + " timestamp=" + nowIso);
        System.out.println("  auto-bundle.bin=" + finalBin.length + " bytes sha256=" + toHex(bundleSha));
        if (generatedNewKeys || printClientKeys) {
            System.out.println("=== LOCAL CLIENT INTEGRATION PARAMETERS (KEEP PRIVATE KEY OUT OF GIT) ===");
            System.out.println("RSA2048_MODULUS_HEX=" + toHex(pubModulus256));
            System.out.println("CHACHA20_READ_KEY_HEX=" + toHex(encKey));
        }
    }

    private static final class ModuleMeta {
        final String name;
        final String sha256;
        final int size;
        final String sigB64;

        ModuleMeta(final String name, final String sha256, final int size, final String sigB64) {
            this.name = name;
            this.sha256 = sha256;
            this.size = size;
            this.sigB64 = sigB64;
        }
    }

    private static byte[] encodeCore(final Properties p) throws Exception {
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        writeCoreItems(dos, p);
        writeStringArray(dos, parseStringList(p.getProperty("dauHoaThiUsers", "")));
        dos.flush();
        return baos.toByteArray();
    }

    private static void writeCoreItems(final DataOutputStream dos, final Properties p) throws Exception {
        dos.writeShort(Integer.parseInt(p.getProperty("itemOldBait1").trim()));
        dos.writeShort(Integer.parseInt(p.getProperty("itemOldBait2").trim()));
        dos.writeShort(Integer.parseInt(p.getProperty("itemBait").trim()));
        dos.writeShort(Integer.parseInt(p.getProperty("itemRodBamboo").trim()));
        dos.writeShort(Integer.parseInt(p.getProperty("itemRodIron").trim()));
        dos.writeShort(Integer.parseInt(p.getProperty("itemRodVip").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("mapEcoShop").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("ecoShopX").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("ecoShopY").trim()));
    }

    private static byte[] encodeFarm(final Properties p) throws Exception {
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        final int[] spIds = parseIntList(p.getProperty("species.ids"));
        dos.writeShort(spIds.length);
        for (int i = 0; i < spIds.length; ++i) {
            dos.writeInt(spIds[i]);
            dos.writeUTF(p.getProperty("species." + spIds[i], "#" + spIds[i]));
        }
        writeIntArray(dos, parseIntList(p.getProperty("restock.order")));
        writeIntArray(dos, parseIntList(p.getProperty("unit1.types")));
        writeIntArray(dos, parseIntList(p.getProperty("unit2.types")));
        writeIntArray(dos, parseIntList(p.getProperty("unit3.types")));
        writeIntArray(dos, parseIntList(p.getProperty("fish.types")));
        writeIntArray(dos, parseIntList(p.getProperty("meat.types")));
        writeIntArray(dos, parseIntList(p.getProperty("harvest50.types")));
        writeIntArray(dos, parseIntList(p.getProperty("harvest51.types")));
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] encodeFish(final Properties p) throws Exception {
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        final int[] mapIds = parseIntList(p.getProperty("map.ids"));
        final int[] ticketIds = parseIntList(p.getProperty("ticket.ids"));
        final int[] ticketCurs = parseIntList(p.getProperty("ticket.currencies"));
        final int[][] enterCoords = parseCoordList(p.getProperty("enter.coords"));
        dos.writeShort(mapIds.length);
        for (int i = 0; i < mapIds.length; ++i) {
            dos.writeInt(mapIds[i]);
            dos.writeInt(ticketIds[i]);
            dos.writeInt(ticketCurs[i]);
            dos.writeInt(enterCoords[i][0]);
            dos.writeInt(enterCoords[i][1]);
        }
        writeIntArray(dos, parseIntList(p.getProperty("zone.limits")));
        final int gCount = Integer.parseInt(p.getProperty("spots.count").trim());
        dos.writeShort(gCount);
        for (int g = 0; g < gCount; ++g) {
            final int[][] pts = parseCoordList(p.getProperty("spots." + g));
            dos.writeShort(pts.length);
            for (int s = 0; s < pts.length; ++s) {
                dos.writeInt(pts[s][0]);
                dos.writeInt(pts[s][1]);
            }
        }
        dos.writeInt(Integer.parseInt(p.getProperty("recognizer.alphaThreshold").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("recognizer.tolDefault").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("recognizer.tolBevel").trim()));
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] encodeKcx(final Properties p) throws Exception {
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(Integer.parseInt(p.getProperty("itemKcx").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("mapJewel").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelZoneMin").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelZoneMax").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelSpawnX").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelSpawnY").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelNpcDefaultX").trim()));
        dos.writeInt(Integer.parseInt(p.getProperty("jewelNpcDefaultY").trim()));
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] encodeCombinedConfig(
            final Properties core,
            final Properties farm,
            final Properties fish,
            final Properties kcx) throws Exception {
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(CONFIG_MAGIC); // "AVCG"

        // Fish map & entrance coords
        final int[] mapIds = parseIntList(fish.getProperty("map.ids"));
        final int[] ticketIds = parseIntList(fish.getProperty("ticket.ids"));
        final int[] ticketCurs = parseIntList(fish.getProperty("ticket.currencies"));
        final int[][] enterCoords = parseCoordList(fish.getProperty("enter.coords"));
        dos.writeShort(mapIds.length);
        for (int i = 0; i < mapIds.length; ++i) {
            dos.writeInt(mapIds[i]);
            dos.writeInt(ticketIds[i]);
            dos.writeInt(ticketCurs[i]);
            dos.writeInt(enterCoords[i][0]);
            dos.writeInt(enterCoords[i][1]);
        }

        // Core items & shop + KCX jewel module
        writeCoreItems(dos, core);
        dos.write(encodeKcx(kcx));

        // Zone limits & fishing spots
        writeIntArray(dos, parseIntList(fish.getProperty("zone.limits")));
        final int gCount = Integer.parseInt(fish.getProperty("spots.count").trim());
        dos.writeShort(gCount);
        for (int g = 0; g < gCount; ++g) {
            final int[][] pts = parseCoordList(fish.getProperty("spots." + g));
            dos.writeShort(pts.length);
            for (int s = 0; s < pts.length; ++s) {
                dos.writeInt(pts[s][0]);
                dos.writeInt(pts[s][1]);
            }
        }

        // Farm species + planning tables + recognizer params
        dos.write(encodeFarm(farm));
        dos.writeInt(Integer.parseInt(fish.getProperty("recognizer.alphaThreshold").trim()));
        dos.writeInt(Integer.parseInt(fish.getProperty("recognizer.tolDefault").trim()));
        dos.writeInt(Integer.parseInt(fish.getProperty("recognizer.tolBevel").trim()));
        writeStringArray(dos, parseStringList(core.getProperty("dauHoaThiUsers", "")));
        dos.flush();
        return baos.toByteArray();
    }

    private static void writeStringArray(final DataOutputStream dos, final String[] arr) throws Exception {
        dos.writeShort(arr.length);
        for (int i = 0; i < arr.length; ++i) {
            dos.writeUTF(arr[i]);
        }
    }

    private static String[] parseStringList(final String csv) {
        if (csv == null || csv.trim().length() == 0) {
            return new String[0];
        }
        final String[] raw = csv.trim().split(",");
        final java.util.List<String> list = new java.util.ArrayList<String>();
        for (int i = 0; i < raw.length; ++i) {
            final String v = raw[i].trim().toLowerCase();
            if (v.length() > 0) {
                list.add(v);
            }
        }
        return list.toArray(new String[0]);
    }

    private static void writeIntArray(final DataOutputStream dos, final int[] arr) throws Exception {
        dos.writeShort(arr.length);
        for (int i = 0; i < arr.length; ++i) {
            dos.writeInt(arr[i]);
        }
    }

    private static Properties loadProps(final File file) throws Exception {
        if (!file.isFile()) {
            throw new IllegalStateException("Missing local-source file: " + file.getPath());
        }
        final Properties p = new Properties();
        try (InputStreamReader r = new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8)) {
            p.load(r);
        }
        return p;
    }

    private static int[] parseIntList(final String csv) {
        final String[] parts = csv.trim().split(",");
        final int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; ++i) {
            out[i] = Integer.parseInt(parts[i].trim());
        }
        return out;
    }

    private static int[][] parseCoordList(final String spec) {
        final String[] parts = spec.trim().split(",");
        final int[][] out = new int[parts.length][2];
        for (int i = 0; i < parts.length; ++i) {
            final String[] xy = parts[i].trim().split(":");
            out[i][0] = Integer.parseInt(xy[0].trim());
            out[i][1] = Integer.parseInt(xy[1].trim());
        }
        return out;
    }

    private static KeyPair loadOrCreateRsaKeyPair(final File privFile, final File pubFile) throws Exception {
        if (privFile.isFile() && pubFile.isFile()) {
            final KeyFactory kf = KeyFactory.getInstance("RSA");
            final PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(readAll(privFile)));
            final PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(readAll(pubFile)));
            return new KeyPair(pub, priv);
        }
        if (privFile.getParentFile() != null) privFile.getParentFile().mkdirs();
        final KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4), RNG);
        final KeyPair kp = kpg.generateKeyPair();
        writeFile(privFile, kp.getPrivate().getEncoded());
        writeFile(pubFile, kp.getPublic().getEncoded());
        return kp;
    }

    private static byte[] loadOrCreateSymmetricKey(final File keyFile) throws Exception {
        if (keyFile.isFile() && keyFile.length() == 32L) {
            return readAll(keyFile);
        }
        if (keyFile.getParentFile() != null) keyFile.getParentFile().mkdirs();
        final byte[] key = randomBytes(32);
        writeFile(keyFile, key);
        return key;
    }

    private static byte[] signRsaSha256(final PrivateKey priv, final byte[] data) throws Exception {
        final Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(priv, RNG);
        sig.update(data);
        return sig.sign();
    }

    private static byte[] toFixedBytes(final byte[] raw, final int len) {
        final byte[] out = new byte[len];
        if (raw.length >= len) {
            System.arraycopy(raw, raw.length - len, out, 0, len);
        }
        else {
            System.arraycopy(raw, 0, out, len - raw.length, raw.length);
        }
        return out;
    }

    private static byte[] randomBytes(final int len) {
        final byte[] out = new byte[len];
        RNG.nextBytes(out);
        return out;
    }

    private static byte[] sha256(final byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static byte[] chacha20Xor(final byte[] key32, final byte[] nonce12, final int counter, final byte[] input) {
        final byte[] out = new byte[input.length];
        final int[] state = new int[16];
        final int[] work = new int[16];
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
        for (int i = 0; i < 8; ++i) state[4 + i] = le32(key32, i << 2);
        state[12] = counter;
        state[13] = le32(nonce12, 0);
        state[14] = le32(nonce12, 4);
        state[15] = le32(nonce12, 8);
        int off = 0;
        final byte[] block = new byte[64];
        while (off < input.length) {
            System.arraycopy(state, 0, work, 0, 16);
            for (int r = 0; r < 10; ++r) {
                qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13); qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15);
                qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12); qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; ++i) {
                final int v = work[i] + state[i];
                block[i << 2] = (byte) (v & 0xFF);
                block[(i << 2) + 1] = (byte) ((v >>> 8) & 0xFF);
                block[(i << 2) + 2] = (byte) ((v >>> 16) & 0xFF);
                block[(i << 2) + 3] = (byte) ((v >>> 24) & 0xFF);
            }
            final int n = Math.min(64, input.length - off);
            for (int i = 0; i < n; ++i) out[off + i] = (byte) (input[off + i] ^ block[i]);
            off += n;
            ++state[12];
        }
        return out;
    }

    private static void qr(final int[] x, final int a, final int b, final int c, final int d) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    private static int le32(final byte[] b, final int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8) | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static String toHex(final byte[] bytes) {
        final StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (int i = 0; i < bytes.length; ++i) {
            final int v = bytes[i] & 0xFF;
            if (v < 16) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        return sb.toString();
    }

    private static byte[] readAll(final File f) throws Exception {
        final byte[] b = new byte[(int) f.length()];
        try (FileInputStream fis = new FileInputStream(f)) {
            int off = 0;
            while (off < b.length) {
                final int n = fis.read(b, off, b.length - off);
                if (n < 0) break;
                off += n;
            }
        }
        return b;
    }

    private static void writeFile(final File f, final byte[] data) throws Exception {
        if (f.getParentFile() != null) f.getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(data);
        }
    }
}
