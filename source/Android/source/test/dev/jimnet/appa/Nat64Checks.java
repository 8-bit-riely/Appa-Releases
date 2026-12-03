package dev.jimnet.appa;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Random;

/** Offline regression test against the address policy used by Protection. */
public final class Nat64Checks {
    private static final long NOW = 1796287000L;

    private static InetAddress translated(InetAddress v4) throws Exception {
        byte[] bytes = new byte[16];
        bytes[1] = 0x64;
        bytes[2] = (byte) 0xff;
        bytes[3] = (byte) 0x9b;
        System.arraycopy(v4.getAddress(), 0, bytes, 12, 4);
        return InetAddress.getByAddress(bytes);
    }

    private static Rules peers(InetAddress... listed) throws Exception {
        Rules.Builder b = new Rules.Builder(2);
        for (int i = 0; i < 100; i++) b.add(Rules.key("offline-fixture-" + i));
        for (InetAddress ip : listed) b.add(Rules.hash(ip.getAddress()));
        return b.finish(NOW);
    }

    private static void expect(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        Rules clear = peers();
        InetAddress publicV4 = InetAddress.getByName("8.8.8.8");
        InetAddress translated = translated(publicV4);
        expect(PeerAddresses.allowsAddress(translated, clear, NOW), "public translated route");
        Inet6Address scoped = Inet6Address.getByAddress(null, translated.getAddress(), 3);
        expect(scoped.getScopeId() == 3, "fixture retains its numeric zone");
        expect(!PeerAddresses.publicAddress(scoped), "translated route with zone");
        expect(!PeerAddresses.allowsAddress(scoped, clear, NOW), "scoped peer with clear lists");
        for (String restricted : new String[]{"0.0.0.0", "10.0.0.1", "100.64.0.1",
                "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1", "192.0.2.1",
                "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255"}) {
            InetAddress ip = InetAddress.getByName(restricted);
            expect(!PeerAddresses.allowsAddress(translated(ip), clear, NOW), restricted);
        }
        Random gen = new Random(6052);
        for (int i = 0; i < 4096; i++) {
            byte[] bytes = new byte[4];
            gen.nextBytes(bytes);
            InetAddress v4 = InetAddress.getByAddress(bytes);
            expect(PeerAddresses.publicAddress(translated(v4)) == PeerAddresses.publicAddress(v4),
                    "native policy differs for " + v4);
        }
        Rules inner = peers(publicV4), outer = peers(translated);
        expect(!PeerAddresses.allowsAddress(translated, inner, NOW), "embedded peer list");
        expect(!PeerAddresses.allowsAddress(translated, outer, NOW), "outer peer list");
        expect(PeerAddresses.allowsAddress(publicV4, outer, NOW), "unrelated native route");
        expect(PeerAddresses.allowsAddress(translated, inner, NOW + 8 * Rules.DAY), "existing expiry");
        for (int i = 0; i < 12; i++) {
            byte[] bytes = translated.getAddress();
            bytes[i] ^= 1;
            expect(!PeerAddresses.publicAddress(InetAddress.getByAddress(bytes)), "prefix byte " + i);
        }
        boolean allAllowed = true;
        for (InetAddress ip : new InetAddress[]{translated(InetAddress.getByName("1.1.1.1")), translated}) {
            allAllowed &= PeerAddresses.allowsAddress(ip, inner, NOW);
        }
        expect(!allAllowed, "mixed listed and unlisted translated peers");
        System.out.println("PASS Android NAT64 native-address parity, scope, deny lists, mixed peers and expiry");
    }
}
