package dev.jimnet.appa;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/** Address policy shared by native reads, the WebView checks, and IP feed validation. */
final class PeerAddresses {
    private PeerAddresses() {}

    // RFC 6052 well-known /96. Other translation prefixes are not inferred.
    private static InetAddress translatedIPv4(byte[] bytes) {
        if (bytes.length != 16 || bytes[0] != 0 || bytes[1] != 0x64 ||
                bytes[2] != (byte) 0xff || bytes[3] != (byte) 0x9b) return null;
        for (int i = 4; i < 12; i++) if (bytes[i] != 0) return null;
        try {
            return InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16));
        } catch (UnknownHostException impossibleLength) {
            throw new AssertionError(impossibleLength);
        }
    }
    static boolean publicAddress(InetAddress a){
        if(a==null||a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isSiteLocalAddress()||
           a.isLinkLocalAddress()||a.isMulticastAddress())return false;
        byte[] bytes=a.getAddress();
        int x=bytes[0]&255,y=bytes[1]&255,z=bytes[2]&255;
        if(bytes.length==4)return x!=0&&x<224&&!(x==100&&y>=64&&y<128)&&
            !(x==192&&y==0&&(z==0||z==2))&&!(x==198&&(y==18||y==19||y==51&&z==100))&&
            !(x==203&&y==0&&z==113);
        InetAddress embedded = translatedIPv4(bytes);
        if (embedded != null) {
            Inet6Address outer = (Inet6Address) a;
            return outer.getScopeId() == 0 && outer.getScopedInterface() == null
                    && publicAddress(embedded);
        }
        return bytes.length==16&&(x&224)==32&&!(x==32&&y==1&&z==13&&(bytes[3]&255)==184);
    }
    static boolean allowsAddress(InetAddress ip, Rules peers, long now) {
        if (!publicAddress(ip)) return false;
        if (!peers.fresh(now)) return true;
        byte[] bytes = ip.getAddress();
        if (peers.contains(Rules.hash(bytes))) return false;
        InetAddress embedded = translatedIPv4(bytes);
        return embedded == null || !peers.contains(Rules.hash(embedded.getAddress()));
    }
}
