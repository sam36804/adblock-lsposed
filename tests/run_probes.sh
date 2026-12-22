#!/usr/bin/env bash
# 回归探针：S1 畸形 DNS 不溢出（ASan）+ M13 native 分片拼头/SNI
# + M2 异步队列 + M13 Java 拼头（纯 Java 类独立编译运行）
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
python3 - "$TMP/probe.c" <<'PY'
import pathlib,sys
t=pathlib.Path("native/adnative.c").read_text()
fn=t[t.index("static int parse_dns_name"):t.index("/* S2: getaddrinfo")]
frag=t[t.index("/*PROBE-FRAG-BEGIN*/"):t.index("/*PROBE-FRAG-END*/")]
pathlib.Path(sys.argv[1]).write_text(
"#include <stdio.h>\n#include <string.h>\n#include <ctype.h>\n#include <stddef.h>\n"
"#include <pthread.h>\n"+fn+frag+r'''
int main(){
  char name[256]; int pass=0,total=0;
  unsigned char ok[]={0,0,0,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  total++; if(parse_dns_name(ok,sizeof ok,name,sizeof name)&&!strcmp(name,"example.com"))pass++;
  unsigned char bad[300]={0}; bad[5]=1; bad[12]=255; memset(bad+13,'a',255);
  total++; if(!parse_dns_name(bad,sizeof bad,name,sizeof name))pass++;
  unsigned char ptr[]={0,0,0,0,0,1,0,0,0,0,0,0,0xC0,0x0C,0,1,0,1};
  total++; if(!parse_dns_name(ptr,sizeof ptr,name,sizeof name))pass++;
  unsigned char lng[400]={0}; lng[5]=1; size_t pos=12;
  for(int s=0;s<5;s++){lng[pos++]=63; memset(lng+pos,'b',63); pos+=63;} lng[pos]=0;
  total++; if(!parse_dns_name(lng,pos+5,name,sizeof name))pass++;
  total++; if(!parse_dns_name(ok,16,name,sizeof name))pass++;
  unsigned char inv[]={0,0,0,0,0,1,0,0,0,0,0,0,3,'a',0x01,'b',0};
  total++; if(!parse_dns_name(inv,sizeof inv,name,sizeof name))pass++;
  printf("DNS_PROBE %d/%d\n",pass,total);
  if(pass!=total) return 1;

  /* M13 native 分片 */
  pass=0; total=0;
  unsigned char out[16384]; size_t olen=0; int kind=0;
  const char *h1="GET /a HTTP/1.1\r\nHo";
  const char *h2="st: ads.example.com\r\n\r\n";
  total++; if(frag_offer(10,(const unsigned char*)h1,strlen(h1),out,sizeof out,&olen,&kind)==0)pass++;
  total++; if(frag_offer(10,(const unsigned char*)h2,strlen(h2),out,sizeof out,&olen,&kind)==1
      &&kind==1&&parse_http_host(out,olen,name,sizeof name)
      &&!strcmp(name,"ads.example.com"))pass++;
  const char *h3="POST /x HTTP/1.1\r\nhOST: Tracker.Example.COM:8080\r\n\r\n";
  total++; if(frag_offer(11,(const unsigned char*)h3,strlen(h3),out,sizeof out,&olen,&kind)==1
      &&parse_http_host(out,olen,name,sizeof name)
      &&!strcmp(name,"Tracker.Example.COM"))pass++;
  const char *a1="GET / HTTP/1.1\r\nHost: aaa.example.com\r\n";
  const char *b1="GET / HTTP/1.1\r\nHost: bbb.example.com\r\n";
  frag_offer(20,(const unsigned char*)a1,strlen(a1),out,sizeof out,&olen,&kind);
  frag_offer(21,(const unsigned char*)b1,strlen(b1),out,sizeof out,&olen,&kind);
  total++; if(frag_offer(21,(const unsigned char*)"\r\n",2,out,sizeof out,&olen,&kind)==1
      &&parse_http_host(out,olen,name,sizeof name)
      &&!strcmp(name,"bbb.example.com"))pass++;
  total++; if(frag_offer(20,(const unsigned char*)"\r\n",2,out,sizeof out,&olen,&kind)==1
      &&parse_http_host(out,olen,name,sizeof name)
      &&!strcmp(name,"aaa.example.com"))pass++;
  static unsigned char big[20000];
  memcpy(big,"GET / HTTP/1.1\r\nX: ",19); memset(big+19,'a',sizeof big-19);
  total++; if(frag_offer(30,big,9000,out,sizeof out,&olen,&kind)==0)pass++;
  total++; if(frag_offer(30,big,9000,out,sizeof out,&olen,&kind)==-1)pass++;
  total++; if(frag_offer(31,(const unsigned char*)"\x00\x01\x02binary",9,out,sizeof out,&olen,&kind)==-1)pass++;
  frag_offer(40,(const unsigned char*)h1,strlen(h1),out,sizeof out,&olen,&kind);
  frag_reset(40);
  total++; if(frag_offer(40,(const unsigned char*)h2,strlen(h2),out,sizeof out,&olen,&kind)==-1)pass++;
  /* TLS ClientHello 分片 + SNI */
  unsigned char hello[128]; size_t hp=0;
  const char *sni="ads.example.net"; size_t sl=strlen(sni);
  size_t ext_total=4+2+1+2+sl;
  size_t body=4+2+32+1+4+2+2+ext_total;
  hello[hp++]=0x16; hello[hp++]=0x03; hello[hp++]=0x01;
  hello[hp++]=(unsigned char)(body>>8); hello[hp++]=(unsigned char)body;
  hello[hp++]=0x01; hello[hp++]=0; hello[hp++]=(unsigned char)((body-4)>>8);
  hello[hp++]=(unsigned char)(body-4);
  hello[hp++]=0x03; hello[hp++]=0x03; memset(hello+hp,0x11,32); hp+=32;
  hello[hp++]=0;
  hello[hp++]=0; hello[hp++]=2; hello[hp++]=0x13; hello[hp++]=0x01;
  hello[hp++]=1; hello[hp++]=0;
  hello[hp++]=(unsigned char)(ext_total>>8); hello[hp++]=(unsigned char)ext_total;
  hello[hp++]=0; hello[hp++]=0;
  size_t edata=2+1+2+sl;
  hello[hp++]=(unsigned char)(edata>>8); hello[hp++]=(unsigned char)edata;
  hello[hp++]=(unsigned char)((edata-2)>>8); hello[hp++]=(unsigned char)(edata-2);
  hello[hp++]=0;
  hello[hp++]=(unsigned char)(sl>>8); hello[hp++]=(unsigned char)sl;
  memcpy(hello+hp,sni,sl); hp+=sl;
  total++; if(frag_offer(50,hello,20,out,sizeof out,&olen,&kind)==0)pass++;
  total++; if(frag_offer(50,hello+20,hp-20,out,sizeof out,&olen,&kind)==1
      &&kind==2&&parse_tls_sni(out,olen,name,sizeof name)
      &&!strcmp(name,sni))pass++;
  unsigned char evil[64]; memcpy(evil,hello,64); evil[43]=0xFF; evil[44]=0xFF;
  total++; if(!parse_tls_sni(evil,sizeof evil,name,sizeof name))pass++;
  printf("FRAG_PROBE %d/%d\n",pass,total);
  return pass==total?0:1;
}
''')
PY
gcc -std=c11 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/probe" "$TMP/probe.c" -pthread
ASAN_OPTIONS=detect_leaks=0 "$TMP/probe"

# Java 探针：M2 队列 + M13 拼头（纯 Java，无 Android 依赖）
JAVAC="${JAVAC:-javac}"
if command -v "$JAVAC" >/dev/null 2>&1 || [ -x "$JAVAC" ]; then
  mkdir -p "$TMP/jclasses"
  cat > "$TMP/ProbeMain.java" <<'JAVA'
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
public class ProbeMain {
    static int pass=0,total=0;
    static void check(boolean c){ total++; if(c)pass++; }
    public static void main(String[] a) throws Exception {
        Class<?> lq = Class.forName("com.lvmancang.adblock.LogQueue");
        Class<?> sinkCls = Class.forName("com.lvmancang.adblock.LogQueue$Sink");
        List<Object> got = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch latch = new CountDownLatch(3);
        Object sink = Proxy.newProxyInstance(ProbeMain.class.getClassLoader(),
            new Class<?>[]{sinkCls}, (p,m,args)->{ got.add(args[0]); latch.countDown(); return true; });
        Constructor<?> ctor = lq.getDeclaredConstructor(int.class,int.class,sinkCls);
        ctor.setAccessible(true);
        Object q = ctor.newInstance(4,2,sink);
        Method offer = lq.getDeclaredMethod("offer",Object.class); offer.setAccessible(true);
        Method dropped = lq.getDeclaredMethod("droppedCount"); dropped.setAccessible(true);
        CountDownLatch block = new CountDownLatch(1);
        Object sink2 = Proxy.newProxyInstance(ProbeMain.class.getClassLoader(),
            new Class<?>[]{sinkCls}, (p,m,args)->{ block.await(5,TimeUnit.SECONDS); return true; });
        Object q2 = ctor.newInstance(2,1,sink2);
        offer.invoke(q2,"a");
        Thread.sleep(200);
        offer.invoke(q2,"b"); offer.invoke(q2,"c");
        Object r = offer.invoke(q2,"d");
        check(Boolean.FALSE.equals(r));
        check(((Long)dropped.invoke(q2))==1L);
        block.countDown();
        offer.invoke(q,"x"); offer.invoke(q,"y"); offer.invoke(q,"z");
        check(latch.await(5,TimeUnit.SECONDS));
        check(got.size()==3 && got.contains("x") && got.contains("z"));
        check(((Long)dropped.invoke(q))==0L);

        Class<?> ha = Class.forName("com.lvmancang.adblock.HttpHeadAssembler");
        Constructor<?> hc = ha.getDeclaredConstructor(); hc.setAccessible(true);
        Method feed = ha.getDeclaredMethod("feed",byte[].class); feed.setAccessible(true);
        Method droppedH = ha.getDeclaredMethod("droppedCount"); droppedH.setAccessible(true);
        Object asm = hc.newInstance();
        List<?> out1 = (List<?>)feed.invoke(asm,"GET /a HTTP/1.1\r\nHo".getBytes(StandardCharsets.ISO_8859_1));
        check(out1.isEmpty());
        List<?> out2 = (List<?>)feed.invoke(asm,"st: ads.example.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        check(out2.size()==1 && new String((byte[])out2.get(0),StandardCharsets.ISO_8859_1).contains("ads.example.com"));
        Object asm2 = hc.newInstance();
        feed.invoke(asm2,"GE".getBytes(StandardCharsets.ISO_8859_1));
        List<?> out3 = (List<?>)feed.invoke(asm2,"T / HTTP/1.1\r\nHost: a.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        check(out3.size()==1);
        Object asm3 = hc.newInstance();
        check(((List<?>)feed.invoke(asm3,new byte[]{0,1,2,3})).isEmpty());
        Object asm4 = hc.newInstance();
        String two="POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 3\r\n\r\nabc"
                  +"GET /2 HTTP/1.1\r\nHost: b.com\r\n\r\n";
        List<?> out4 = (List<?>)feed.invoke(asm4,two.getBytes(StandardCharsets.ISO_8859_1));
        check(out4.size()==2 && new String((byte[])out4.get(1),StandardCharsets.ISO_8859_1).contains("b.com"));
        Object asm5 = hc.newInstance();
        byte[] big=new byte[20000]; Arrays.fill(big,(byte)'a');
        System.arraycopy("GET / HTTP/1.1\r\nX: ".getBytes(StandardCharsets.ISO_8859_1),0,big,0,19);
        feed.invoke(asm5,Arrays.copyOf(big,9000));
        feed.invoke(asm5,Arrays.copyOfRange(big,9000,20000));
        check(((Integer)droppedH.invoke(asm5))>=1);
        // v0.36 chunked 状态机：分片 chunk + trailer + 粘包下一条
        Object asm6 = hc.newInstance();
        String ch1="POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        List<?> out5 = (List<?>)feed.invoke(asm6,ch1.getBytes(StandardCharsets.ISO_8859_1));
        check(out5.size()==1);
        String ch2="lo\r\n0\r\nX-T: 1\r\n\r\nGET /2 HTTP/1.1\r\nHost: b.com\r\n\r\n";
        List<?> out6 = (List<?>)feed.invoke(asm6,ch2.getBytes(StandardCharsets.ISO_8859_1));
        check(out6.size()==1 && new String((byte[])out6.get(0),StandardCharsets.ISO_8859_1).contains("b.com"));
        Object asm7 = hc.newInstance();
        String ch3="POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                  +"3\r\nabc\r\n0\r\n\r\nGET /3 HTTP/1.1\r\nHost: c.com\r\n\r\n";
        List<?> out7 = (List<?>)feed.invoke(asm7,ch3.getBytes(StandardCharsets.ISO_8859_1));
        check(out7.size()==2 && new String((byte[])out7.get(1),StandardCharsets.ISO_8859_1).contains("c.com"));
        Object asm8 = hc.newInstance();
        String ch4="POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
                  +"a;ext=1\r\n0123456789\r\n0\r\n\r\n";
        List<?> out8 = (List<?>)feed.invoke(asm8,ch4.getBytes(StandardCharsets.ISO_8859_1));
        check(out8.size()==1);
        List<?> out9 = (List<?>)feed.invoke(asm8,
            "GET /4 HTTP/1.1\r\nHost: d.com\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
        check(out9.size()==1 && new String((byte[])out9.get(0),StandardCharsets.ISO_8859_1).contains("d.com"));
        // v0.37: chunked+Content-Length 并存只按 chunked 跳，下一条不被吞
        Object asm9 = hc.newInstance();
        String ch5="POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n"
                  +"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
                  +"GET /5 HTTP/1.1\r\nHost: e.com\r\n\r\n";
        List<?> out10 = (List<?>)feed.invoke(asm9,ch5.getBytes(StandardCharsets.ISO_8859_1));
        check(out10.size()==2 && new String((byte[])out10.get(1),StandardCharsets.ISO_8859_1).contains("e.com"));
        // v0.37: 负 chunk size 放弃同步并计数
        Object asm10 = hc.newInstance();
        String ch6="POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n";
        feed.invoke(asm10,ch6.getBytes(StandardCharsets.ISO_8859_1));
        check(((Integer)droppedH.invoke(asm10))>=1);
        System.out.println("JAVA_PROBE "+pass+"/"+total);
        if(pass!=total) System.exit(1);
    }
}
JAVA
  "$JAVAC" -encoding UTF-8 -d "$TMP/jclasses" \
    app/src/com/lvmancang/adblock/LogQueue.java \
    app/src/com/lvmancang/adblock/HttpHeadAssembler.java \
    "$TMP/ProbeMain.java"
  java -cp "$TMP/jclasses" ProbeMain
else
  echo "JAVA_PROBE skipped: 无 javac"
fi
echo PROBES_OK
