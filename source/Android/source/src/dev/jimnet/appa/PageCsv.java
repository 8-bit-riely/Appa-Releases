package dev.jimnet.appa;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.UnaryOperator;
import static dev.jimnet.appa.Rules.check;

/** Stream the verified online CSV. Never keep reported URLs in the cache. */
final class PageCsv {
    private static final class Limited extends FilterInputStream {
        int left=64*1024*1024;
        Limited(InputStream in){super(in);}
        @Override public int read(byte[] b,int off,int len)throws IOException{
            int n=in.read(b,off,Math.min(len,left+1));check(n<=left);if(n>0)left-=n;return n;
        }
        @Override public int read()throws IOException{
            int c=in.read();if(c>=0)check(--left>=0);return c;
        }
    }
    private static List<String> row(PushbackReader r)throws IOException{
        List<String> fields=new ArrayList<>();
        StringBuilder s=new StringBuilder();
        boolean quoted=false,closed=false;
        for(int size=0;;size++){
            check(size<=65536&&fields.size()<64);
            int c=r.read();
            if(quoted){
                check(c>=0);
                if(c=='"'){
                    int next=r.read();
                    if(next=='"')s.append('"');
                    else{quoted=false;closed=true;if(next>=0)r.unread(next);}
                }else s.append((char)c);
            }else if(c<0||c==','||c=='\r'||c=='\n'){
                if(c<0&&size==0)return null;
                fields.add(s.toString());s.setLength(0);closed=false;
                if(c==',')continue;
                if(c=='\r'){int next=r.read();if(next>=0&&next!='\n')r.unread(next);}
                return fields;
            }else{
                check(!closed);
                if(c=='"'&&s.length()==0)quoted=true;
                else s.append((char)c);
            }
        }
    }
    static Rules parse(InputStream stream,long stamp,UnaryOperator<String> ascii)throws IOException{
        PushbackReader r=new PushbackReader(new BufferedReader(new InputStreamReader(
            new Limited(stream),StandardCharsets.UTF_8.newDecoder())));
        int first=r.read();if(first>=0&&first!=0xfeff)r.unread(first);
        List<String> header=row(r);check(header!=null&&header.contains("phish_id"));
        int url=header.indexOf("url"),verified=header.indexOf("verified"),online=header.indexOf("online");
        check(url>=0&&verified>=0&&online>=0);
        Rules.Builder b=new Rules.Builder(0);
        int count=0;
        for(List<String> fields;(fields=row(r))!=null;){
            check(++count<=500000);
            if(fields.size()==1&&fields.get(0).isEmpty())continue;
            check(fields.size()==header.size());
            if(!"yes".equals(fields.get(verified))||!"yes".equals(fields.get(online)))continue;
            try{b.add(Rules.key(new Rules.Address(fields.get(url),ascii).full));}
            catch(IllegalArgumentException ignored){/* Outside the public HTTPS address space. */}
        }
        return b.finish(stamp);
    }
}
