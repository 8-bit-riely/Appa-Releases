package dev.jimnet.appa;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.UnaryOperator;

public final class RuleChecks {
    static final UnaryOperator<String> ASCII=s->s.toLowerCase(Locale.ROOT);
    static Rules.Address addr(String s){return new Rules.Address(s,ASCII);}
    static void expect(boolean b){if(!b)throw new AssertionError();}
    static Rules fixture(int type,long stamp,String... entries)throws Exception{
        Rules.Builder b=new Rules.Builder(type);
        for(int i=0;i<100;i++)b.add(Rules.key("filler-"+i));
        for(String s:entries)b.add(Rules.key(s));
        return b.finish(stamp);
    }
    public static void main(String[] args)throws Exception{
        long now=1796287000L;
        Rules[] r=new Rules[4];
        for(int i=0;i<4;i++){
            byte[] bytes=Files.readAllBytes(Paths.get(args[0],Rules.NAMES[i]+".bin"));
            r[i]=Rules.load(i,new ByteArrayInputStream(bytes));
            ByteArrayOutputStream copy=new ByteArrayOutputStream();r[i].save(copy);
            expect(Arrays.equals(bytes,copy.toByteArray()));
            bytes[bytes.length-1]^=1;
            try{Rules.load(i,new ByteArrayInputStream(bytes));throw new AssertionError();}catch(IOException ok){}
            System.out.println(Rules.NAMES[i]+" keys "+r[i].keys.length/32);
        }
        expect(Rules.reason(addr("https://securepubads.g.doubleclick.net/robots.txt"),r,now)!=null);
        String base="https://shared.example/";
        r[0]=fixture(0,now,base+"blocked",base+"good#reported");
        r[1]=fixture(1,now,"listed.example");
        expect(Rules.reason(addr(base+"good#other"),r,now)==null);
        expect(Rules.reason(addr(base+"good#reported"),r,now)!=null);
        expect(Rules.reason(addr(base+"a/%2e%2E/blocked#one"),r,now)!=null);
        expect(Rules.reason(addr("https://listed.example/"),r,now)!=null);
        expect(Rules.reason(addr("https://other.listed.example/"),r,now)==null);
        expect(Rules.reason(addr(base+"good"),r,now+3*Rules.DAY)!=null);
        expect(addr("HTTPS://SHARED.EXAMPLE:443/café?q=it's#hello world").full.equals(base+"caf%C3%A9?q=it%27s#hello%20world"));
        for(String s:new String[]{"http://example.org","file:///local","https://localhost/","https://127.0.0.1/","https://name@example.org/"}){
            try{addr(s);throw new AssertionError();}catch(IllegalArgumentException ok){}
        }
        StringBuilder csv=new StringBuilder("\ufeffphish_id,url,verified,online,description\r\n");
        for(int i=0;i<100;i++)csv.append(i+",\""+base+i+"#part\",yes,yes,\"comma, quote \"\" and\nnewline\"\r\n");
        csv.append("101,https://shared.example/ignored,no,yes,skip\n");
        Rules parsed=PageCsv.parse(new ByteArrayInputStream(csv.toString().getBytes(StandardCharsets.UTF_8)),now+1,ASCII);
        expect(parsed.keys.length==3200&&parsed.contains(Rules.key(base+"88#part")));
        expect(!parsed.contains(Rules.key(base+"ignored")));
        try{r[0].accept(parsed,now+1);throw new AssertionError();}catch(IOException ok){}
        r[0].accept(fixture(0,now+1,base+"other"),now+1);
        try{r[0].accept(fixture(0,now-1),now);throw new AssertionError();}catch(IOException ok){}
        System.out.println("PASS snapshot round-trip, integrity, address scope, expiry, CSV import, churn and rollback");
    }
}
