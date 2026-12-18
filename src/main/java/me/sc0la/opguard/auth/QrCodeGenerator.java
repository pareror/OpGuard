package me.sc0la.opguard.auth;

import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.NamespacedKey;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.MapMeta;
import org.bukkit.map.MapCanvas;
import org.bukkit.map.MapRenderer;
import org.bukkit.map.MapView;
import org.bukkit.persistence.PersistentDataType;
import org.bukkit.plugin.Plugin;

import java.awt.Color;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Pure-Java ISO/IEC 18004 QR Code (Byte mode, ECC Level L, Versions 1..6 up to 134 bytes)
 * + Minecraft in-game Map renderer for instant Google Authenticator / Authy scanning.
 */
public final class QrCodeGenerator {
    // Version table for ECC Level L (single block for v1..v5, 2 blocks for v6):
    // [version] = {size, totalDataCodewords, eccPerBlock, numBlocks, alignmentCenter}
    private static final int[][] V_SPEC = {
            null,
            {21, 19, 7, 1, 0},
            {25, 34, 10, 1, 18},
            {29, 55, 15, 1, 22},
            {33, 80, 20, 1, 26},
            {37, 108, 26, 1, 30},
            {41, 136, 18, 2, 34}
    };

    private static final int[] GF_EXP = new int[512];
    private static final int[] GF_LOG = new int[256];

    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            GF_EXP[i] = x;
            GF_LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11D;
        }
        for (int i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
    }

    private QrCodeGenerator() {}

    public static boolean[][] encode(String text) {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        int ver = -1;
        for (int v = 1; v < V_SPEC.length; v++) {
            int capacityBytes = V_SPEC[v][1] - 2; // 4-bit mode + 8-bit len + 4-bit terminator <= 2 bytes
            if (data.length <= capacityBytes) {
                ver = v;
                break;
            }
        }
        if (ver < 0) throw new IllegalArgumentException("Payload too long for QR v1..v6: " + data.length);

        int size = V_SPEC[ver][0];
        int dataCodewords = V_SPEC[ver][1];
        int eccPerBlock = V_SPEC[ver][2];
        int numBlocks = V_SPEC[ver][3];
        int alignCenter = V_SPEC[ver][4];

        // 1. Build bit stream: Mode 0100 (Byte) + 8-bit length + data + terminator + pad
        int[] cw = new int[dataCodewords];
        int bitPos = 0;
        bitPos = putBits(cw, bitPos, 0b0100, 4);
        bitPos = putBits(cw, bitPos, data.length, 8);
        for (byte b : data) bitPos = putBits(cw, bitPos, b & 0xFF, 8);
        int totalBits = dataCodewords * 8;
        int term = Math.min(4, totalBits - bitPos);
        bitPos = putBits(cw, bitPos, 0, term);
        if (bitPos % 8 != 0) bitPos += (8 - (bitPos % 8));
        int byteIdx = bitPos / 8;
        int[] pad = {0xEC, 0x11};
        for (int p = 0; byteIdx < dataCodewords; byteIdx++, p++) {
            cw[byteIdx] = pad[p & 1];
        }

        // 2. Reed-Solomon ECC & interleaving
        int blockDataLen = dataCodewords / numBlocks;
        int[][] dataBlocks = new int[numBlocks][blockDataLen];
        int[][] eccBlocks = new int[numBlocks][eccPerBlock];
        int[] gen = rsGenerator(eccPerBlock);
        for (int b = 0; b < numBlocks; b++) {
            System.arraycopy(cw, b * blockDataLen, dataBlocks[b], 0, blockDataLen);
            eccBlocks[b] = rsCompute(dataBlocks[b], gen, eccPerBlock);
        }

        int[] finalBytes = new int[dataCodewords + eccPerBlock * numBlocks];
        int outIdx = 0;
        for (int i = 0; i < blockDataLen; i++) {
            for (int b = 0; b < numBlocks; b++) finalBytes[outIdx++] = dataBlocks[b][i];
        }
        for (int i = 0; i < eccPerBlock; i++) {
            for (int b = 0; b < numBlocks; b++) finalBytes[outIdx++] = eccBlocks[b][i];
        }

        // 3. Place function patterns
        boolean[][] modules = new boolean[size][size];
        boolean[][] isFunction = new boolean[size][size];

        drawFinder(modules, isFunction, 0, 0);
        drawFinder(modules, isFunction, size - 7, 0);
        drawFinder(modules, isFunction, 0, size - 7);
        if (alignCenter > 0) drawAlignment(modules, isFunction, alignCenter, alignCenter);

        for (int i = 8; i < size - 8; i++) {
            setFunc(modules, isFunction, i, 6, i % 2 == 0);
            setFunc(modules, isFunction, 6, i, i % 2 == 0);
        }
        // Dark module & reserve format info areas
        setFunc(modules, isFunction, 8, size - 8, true);
        for (int i = 0; i <= 8; i++) {
            if (i != 6) {
                isFunction[8][i] = true;
                isFunction[i][8] = true;
            }
        }
        for (int i = 0; i < 8; i++) {
            isFunction[8][size - 1 - i] = true;
            isFunction[size - 1 - i][8] = true;
        }

        // 4. Zigzag data placement with Mask 0 ((r + c) % 2 == 0)
        int bitIdx = 0;
        int totalFinalBits = finalBytes.length * 8;
        for (int right = size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            int pairFromRight = (right > 6 ? (size - 1 - right) / 2 : (size - 2 - right) / 2);
            boolean upward = (pairFromRight % 2 == 0);
            for (int vert = 0; vert < size; vert++) {
                int y = upward ? (size - 1 - vert) : vert;
                for (int j = 0; j < 2; j++) {
                    int x = right - j;
                    if (!isFunction[y][x]) {
                        boolean bit = false;
                        if (bitIdx < totalFinalBits) {
                            bit = ((finalBytes[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1) != 0;
                            bitIdx++;
                        }
                        // Mask 0: (y + x) % 2 == 0
                        if (((y + x) & 1) == 0) bit = !bit;
                        modules[y][x] = bit;
                    }
                }
            }
        }

        // 5. Write Format Info for ECC Level L (01) + Mask 0 (000) -> 15-bit format word 0x77C4
        int formatBits = 0x77C4; // precomputed BCH(15,5) + XOR 0x5412 for (01, 000)
        for (int i = 0; i < 6; i++) setBit(modules, 8, i, formatBits, i);
        setBit(modules, 8, 7, formatBits, 6);
        setBit(modules, 8, 8, formatBits, 7);
        setBit(modules, 7, 8, formatBits, 8);
        for (int i = 9; i < 15; i++) setBit(modules, 14 - i, 8, formatBits, i);

        // Bottom-left vertical (7 bits: indices 0..6 -> rows size-1..size-7; row size-8 is dark module)
        for (int i = 0; i < 7; i++) setBit(modules, size - 1 - i, 8, formatBits, i);
        // Top-right horizontal (8 bits: indices 7..14 -> cols size-8..size-1)
        for (int i = 7; i < 15; i++) setBit(modules, 8, size - 15 + i, formatBits, i);

        return modules;
    }

    private static void setBit(boolean[][] m, int y, int x, int word, int bitIndex) {
        m[y][x] = ((word >>> (14 - bitIndex)) & 1) != 0;
    }

    private static void setFunc(boolean[][] m, boolean[][] f, int x, int y, boolean dark) {
        m[y][x] = dark;
        f[y][x] = true;
    }

    private static void drawFinder(boolean[][] m, boolean[][] f, int x0, int y0) {
        int size = m.length;
        for (int dy = -1; dy <= 7; dy++) {
            for (int dx = -1; dx <= 7; dx++) {
                int x = x0 + dx, y = y0 + dy;
                if (x < 0 || y < 0 || x >= size || y >= size) continue;
                boolean dark = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6
                        && (dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4));
                setFunc(m, f, x, y, dark);
            }
        }
    }

    private static void drawAlignment(boolean[][] m, boolean[][] f, int cx, int cy) {
        for (int dy = -2; dy <= 2; dy++) {
            for (int dx = -2; dx <= 2; dx++) {
                boolean dark = Math.max(Math.abs(dx), Math.abs(dy)) != 1;
                setFunc(m, f, cx + dx, cy + dy, dark);
            }
        }
    }

    private static int putBits(int[] cw, int bitPos, int value, int count) {
        for (int i = count - 1; i >= 0; i--) {
            if (((value >>> i) & 1) != 0) {
                cw[bitPos >> 3] |= (1 << (7 - (bitPos & 7)));
            }
            bitPos++;
        }
        return bitPos;
    }

    private static int gfMul(int a, int b) {
        if (a == 0 || b == 0) return 0;
        return GF_EXP[GF_LOG[a] + GF_LOG[b]];
    }

    private static int[] rsGenerator(int degree) {
        int[] poly = new int[degree + 1];
        poly[0] = 1;
        int root = 1;
        for (int i = 0; i < degree; i++) {
            for (int j = i + 1; j >= 1; j--) {
                poly[j] = poly[j] ^ gfMul(poly[j - 1], root);
            }
            root = gfMul(root, 2);
        }
        return poly;
    }

    private static int[] rsCompute(int[] data, int[] gen, int eccLen) {
        int[] rem = new int[eccLen];
        for (int b : data) {
            int factor = b ^ rem[0];
            System.arraycopy(rem, 1, rem, 0, eccLen - 1);
            rem[eccLen - 1] = 0;
            for (int j = 0; j < eccLen; j++) {
                rem[j] ^= gfMul(gen[j + 1], factor);
            }
        }
        return rem;
    }

    // --- Minecraft Map Item Builder ---

    public static NamespacedKey qrMapKey(Plugin plugin) {
        return new NamespacedKey(plugin, "opguard_qr_map");
    }

    public static boolean isQrMap(Plugin plugin, ItemStack item) {
        if (item == null || item.getType() != Material.FILLED_MAP || !item.hasItemMeta()) return false;
        return item.getItemMeta().getPersistentDataContainer().has(qrMapKey(plugin), PersistentDataType.BYTE);
    }

    public static void removeQrMaps(Plugin plugin, Player p) {
        var inv = p.getInventory();
        for (int i = 0; i < inv.getSize(); i++) {
            if (isQrMap(plugin, inv.getItem(i))) {
                inv.setItem(i, null);
            }
        }
    }

    public static boolean giveQrMap(Plugin plugin, Player p, String otpAuthUri) {
        try {
            boolean[][] matrix = encode(otpAuthUri);
            removeQrMaps(plugin, p);
            MapView view = Bukkit.createMap(p.getWorld());
            view.getRenderers().forEach(view::removeRenderer);
            view.setLocked(true);
            view.setTrackingPosition(false);
            view.addRenderer(new MapRenderer(false) {
                private boolean rendered = false;
                @Override
                public void render(MapView map, MapCanvas canvas, Player player) {
                    if (rendered) return;
                    rendered = true;
                    for (int y = 0; y < 128; y++) {
                        for (int x = 0; x < 128; x++) {
                            canvas.setPixelColor(x, y, Color.WHITE);
                        }
                    }
                    int n = matrix.length;
                    int scale = Math.max(1, 116 / n);
                    int pad = (128 - n * scale) / 2;
                    for (int r = 0; r < n; r++) {
                        for (int c = 0; c < n; c++) {
                            Color col = matrix[r][c] ? Color.BLACK : Color.WHITE;
                            for (int sy = 0; sy < scale; sy++) {
                                for (int sx = 0; sx < scale; sx++) {
                                    canvas.setPixelColor(pad + c * scale + sx, pad + r * scale + sy, col);
                                }
                            }
                        }
                    }
                }
            });

            ItemStack mapItem = new ItemStack(Material.FILLED_MAP);
            MapMeta meta = (MapMeta) mapItem.getItemMeta();
            meta.setMapView(view);
            meta.setDisplayName("§b§lOpGuard 2FA QR Code");
            meta.setLore(List.of(
                    "§7Scan with Google Authenticator / Authy",
                    "§7Then run §e/opsetup confirm <6-digit-code>",
                    "§8(Temporary item — auto-removed)"
            ));
            meta.getPersistentDataContainer().set(qrMapKey(plugin), PersistentDataType.BYTE, (byte) 1);
            mapItem.setItemMeta(meta);

            var leftover = p.getInventory().addItem(mapItem);
            return leftover.isEmpty();
        } catch (Exception ex) {
            plugin.getLogger().warning("Could not create QR Map: " + ex.getMessage());
            return false;
        }
    }
}
