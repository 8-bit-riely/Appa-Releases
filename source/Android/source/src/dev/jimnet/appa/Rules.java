package dev.jimnet.appa;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.function.UnaryOperator;

/** Same sorted SHA-256 snapshot format and HTTPS path keys as the desktop reader. */
final class Rules {
    static final long DAY=86400;
    static final String[] NAMES={"pages","hosts","peers","ads"};
    static final String[] MAGIC={"APPAURL1","APPAHST1","APPAIPS1","APPAADS1"};
    static final int[] LIMIT={250000,200000,100000,100000};
    static final long[] AGE={3*DAY,3*DAY,7*DAY,Long.MAX_VALUE};
    static final Pattern DOMAIN=Pattern.compile("(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?");
    static long now(){return System.currentTimeMillis()/1000;}
    static void check(boolean ok)throws IOException{if(!ok)throw new IOException("Invalid protection data");}
    static byte[] hash(byte[] b){
        try{return MessageDigest.getInstance("SHA-256").digest(b);}
        catch(NoSuchAlgorithmException e){throw new AssertionError(e);}
    }
    static byte[] key(String s){return hash(s.getBytes(StandardCharsets.UTF_8));}
    static int compare(byte[] a,int i,byte[] b,int j){
        for(int k=0;k<32;k++){int d=(a[i+k]&255)-(b[j+k]&255);if(d!=0)return d;}
        return 0;
    }
    static byte[] read(InputStream in,int limit)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        byte[] buf=new byte[16384];int n;
        while((n=in.read(buf))!=-1){check(out.size()+n<=limit);out.write(buf,0,n);}
        return out.toByteArray();
    }
    final int type;
    final long stamp;
    final byte[] keys;
    Rules(int t,long when,byte[] data)throws IOException{
        type=t;stamp=when;keys=data;
        check(when>0 && data.length%32==0 && data.length>=3200 && data.length<=32*LIMIT[t]);
        for(int i=32;i<data.length;i+=32)check(compare(data,i-32,data,i)<0);
    }
    boolean fresh(long now){return type==3 || (stamp<=now && now-stamp<AGE[type]);}
    boolean contains(byte[] key){
        int lo=0,hi=keys.length/32;
        while(lo<hi){int m=(lo+hi)>>>1,d=compare(keys,m*32,key,0);
            if(d==0)return true;if(d<0)lo=m+1;else hi=m;}
        return false;
    }
    void accept(Rules newer,long now)throws IOException{
        check(type==newer.type && newer.stamp>=stamp && newer.fresh(now));
        if(type==0 && newer.stamp==stamp)check(Arrays.equals(keys,newer.keys));
        if(newer.stamp-stamp>2*DAY)return;
        int common=0;
        for(int i=0,j=0;i<keys.length && j<newer.keys.length;){
            int d=compare(keys,i,newer.keys,j);
            if(d<=0)i+=32;if(d>=0)j+=32;if(d==0)common+=32;
        }
        check(2*(keys.length-common)<=keys.length && 2*(newer.keys.length-common)<=keys.length);
    }
    static Rules load(int type,InputStream in)throws IOException{
        DataInputStream d=new DataInputStream(in);
        byte[] magic=new byte[8],sum=new byte[32];
        d.readFully(magic);d.readFully(sum);
        check(Arrays.equals(magic,MAGIC[type].getBytes(StandardCharsets.US_ASCII)));
        byte[] payload=read(d,8+32*LIMIT[type]);
        check(payload.length>=8 && MessageDigest.isEqual(sum,hash(payload)));
        return new Rules(type,new DataInputStream(new ByteArrayInputStream(payload)).readLong(),
                         Arrays.copyOfRange(payload,8,payload.length));
    }
    void save(OutputStream out)throws IOException{
        ByteArrayOutputStream buffer=new ByteArrayOutputStream();
        new DataOutputStream(buffer).writeLong(stamp);buffer.write(keys);
        byte[] data=buffer.toByteArray();
        out.write(MAGIC[type].getBytes(StandardCharsets.US_ASCII));out.write(hash(data));out.write(data);
    }
    static final class Builder {
        final int type;
        final TreeSet<byte[]> set=new TreeSet<>((a,b)->compare(a,0,b,0));
        Builder(int t){type=t;}
        void add(byte[] digest)throws IOException{set.add(digest);check(set.size()<=LIMIT[type]);}
        Rules finish(long when)throws IOException{
            byte[] packed=new byte[32*set.size()];int i=0;
            for(byte[] key:set){System.arraycopy(key,0,packed,i,32);i+=32;}
            return new Rules(type,when,packed);
        }
    }

    private static final String HEX="0123456789ABCDEF";
    static String quote(String text,String safe){
        StringBuilder out=new StringBuilder();
        for(byte raw:text.getBytes(StandardCharsets.UTF_8)){
            int c=raw&255;
            if(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||safe.indexOf(c)>=0)out.append((char)c);
            else out.append('%').append(HEX.charAt(c>>4)).append(HEX.charAt(c&15));
        }
        return out.toString();
    }
    static final class Address {
        final String host,page,full;
        Address(String raw,UnaryOperator<String> ascii){
            if(raw==null||raw.length()>8192||!raw.regionMatches(true,0,"https://",0,8)
                    ||raw.indexOf('\\')>=0)throw new IllegalArgumentException();
            int end=8;
            for(int i=0;i<raw.length();i++)if(Character.isISOControl(raw.charAt(i)))throw new IllegalArgumentException();
            while(end<raw.length()&&"/?#".indexOf(raw.charAt(end))<0)end++;
            String name=raw.substring(8,end);
            if(name.endsWith(":443"))name=name.substring(0,name.length()-4);
            if(name.endsWith("."))name=name.substring(0,name.length()-1);
            if(name.isEmpty()||name.indexOf('@')>=0||name.indexOf(':')>=0||name.indexOf('%')>=0)
                throw new IllegalArgumentException();
            host=ascii.apply(name).toLowerCase(Locale.ROOT);
            if(!DOMAIN.matcher(host).matches()||host.endsWith(".localhost")||host.endsWith(".local")
                ||host.endsWith(".internal")||host.endsWith(".home.arpa")||host.endsWith(".lan"))
                throw new IllegalArgumentException();
            int anchor=raw.indexOf('#',end);
            String rest=raw.substring(end,anchor<0?raw.length():anchor);
            int q=rest.indexOf('?');
            String path=q<0?rest:rest.substring(0,q);
            String[] segments=(path.length()==0?"":path.substring(1)).split("/",-1);
            ArrayList<String> parts=new ArrayList<>();
            for(int i=0;i<segments.length;i++){
                String dot=segments[i].replace("%2e",".").replace("%2E",".");
                if(dot.equals(".")||dot.equals("..")){
                    if(dot.length()==2&&!parts.isEmpty())parts.remove(parts.size()-1);
                    if(i==segments.length-1)parts.add("");
                }else parts.add(segments[i]);
            }
            String common="/%:;=@!$&()*+,-._~[]|";
            page="https://"+host+quote("/"+String.join("/",parts),common+"'")
                    +(q<0?"":"?"+quote(rest.substring(q+1),common+"?^{}"+(char)96));
            full=anchor<0?page:page+"#"+quote(raw.substring(anchor+1),common+"?'{}#^");
        }
    }
    static String reason(Address a,Rules[] lists,long now){
        if(!lists[0].fresh(now))return "Phishing page checks need fresh data. Reconnect and try again.";
        byte[] host=key(a.host);
        if(lists[3].contains(host))return "Advertising or tracking host blocked.";
        if(lists[1].fresh(now)&&lists[1].contains(host))return "Reported phishing host blocked.";
        if(lists[0].contains(key(a.page))||(!a.full.equals(a.page)&&lists[0].contains(key(a.full))))
            return "Reported phishing address blocked.";
        return null;
    }
}
