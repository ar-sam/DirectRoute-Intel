#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#define PORT 18764
#define LIMIT 256
#define CHILDREN 256
/* DirectRoute: per-user SOCKS5 TCP policy gateway. No global route mutation. */
enum action {BLOCK, DIRECT, SYSTEM, UPSTREAM};
struct rule {enum action a; char name[256]; int family,bits,wild; unsigned char ip[16];};
struct config {int valid,active,n; enum action fallback; char iface[IF_NAMESIZE],dns[64],gateway[64]; unsigned upstream; struct rule rules[LIMIT];};
static const char *path; static volatile sig_atomic_t stop;
static void dr_log(const char *tag, const char *msg) {
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    char dir[512], logp[544], bakp[548];
    if (snprintf(dir, sizeof dir, "%s/Library/Logs/DirectRoute3", home) >= (int)sizeof dir) return;
    mkdir(dir, 0700);
    if (snprintf(logp, sizeof logp, "%s/directroute.log", dir) >= (int)sizeof logp) return;
    if (snprintf(bakp, sizeof bakp, "%s.1", logp) >= (int)sizeof bakp) return;
    int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size >= 131072) {
        if (flock(fd, LOCK_EX) == 0) {
            if (fstat(fd, &st) == 0 && st.st_size >= 131072) {
                rename(logp, bakp);
                close(fd);
                fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
                if (fd < 0) return;
            } else {
                flock(fd, LOCK_UN);
            }
        }
    }
    time_t now = time(NULL);
    struct tm tm; gmtime_r(&now, &tm);
    char line[512];
    int n = snprintf(line, sizeof line, "%04d-%02d-%02dT%02d:%02d:%02dZ [engine] %s: %s\n",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tag, msg);
    if (n > 0) {
        size_t len = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
        ssize_t w = write(fd, line, len); (void)w;
    }
    close(fd);
}
static void halt(int s){(void)s;stop=1;}
static int readn(int f,void *v,size_t n){unsigned char *p=v;while(n){ssize_t z=recv(f,p,n,0);if(z<0&&errno==EINTR)continue;if(z<=0)return 0;p+=z;n-=(size_t)z;}return 1;}
static int writeall(int f,const void *v,size_t n){const unsigned char *p=v;while(n){ssize_t z=send(f,p,n,0);if(z<0&&errno==EINTR)continue;if(z<=0)return 0;p+=z;n-=(size_t)z;}return 1;}
static void timeout(int f,int s){struct timeval t={s,0};setsockopt(f,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);setsockopt(f,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t);}
static int address(const char*s,unsigned char*b){if(inet_pton(AF_INET,s,b)==1)return AF_INET;if(inet_pton(AF_INET6,s,b)==1)return AF_INET6;return 0;}
static int hostvalid(char*s){size_t n=strlen(s),l=0;if(n&&s[n-1]=='.')s[--n]=0;if(!n||n>253)return 0;for(size_t i=0;i<n;i++){unsigned char c=s[i];if(c>127)return 0;s[i]=(char)tolower(c);if(c=='.'){if(!l||s[i-1]=='-')return 0;l=0;}else if(!(isalnum(c)||c=='-')||(!l&&c=='-')||++l>63)return 0;}return l&&s[n-1]!='-';}
static int ifacevalid(const char*s){size_t n=strlen(s);if(n<3||n>=IF_NAMESIZE||strncmp(s,"en",2))return 0;for(size_t i=2;i<n;i++)if(!isdigit((unsigned char)s[i]))return 0;return 1;}
static int number(const char*s,int max){if(!*s)return -1;int n=0;for(;*s;s++){if(!isdigit((unsigned char)*s))return -1;n=n*10+*s-'0';if(n>max)return -1;}return n;}
static int ruleparse(struct rule*r,const char*s){if(strlen(s)>=sizeof r->name)return 0;snprintf(r->name,sizeof r->name,"%s",s);char *slash=strchr(r->name,'/');if(slash){*slash++=0;r->family=address(r->name,r->ip);if(!r->family)return 0;r->bits=number(slash,r->family==AF_INET?32:128);return r->bits>=0;}r->family=address(r->name,r->ip);if(r->family){r->bits=r->family==AF_INET?32:128;return 1;}r->wild=!strncmp(r->name,"*.",2);if(r->wild)memmove(r->name,r->name+2,strlen(r->name+2)+1);return hostvalid(r->name)&&strchr(r->name,'.')!=NULL;}
static enum action act(const char*s){if(!strcmp(s,"direct"))return DIRECT;if(!strcmp(s,"system"))return SYSTEM;if(!strcmp(s,"upstream"))return UPSTREAM;return BLOCK;}
static struct config load(void){struct config c={0};FILE*f=fopen(path,"r");if(!f)return c;char b[1024];int version=0,seen=0;while(fgets(b,sizeof b,f)){size_t n=strlen(b);if(!n||b[n-1]!='\n')goto bad;b[n-1]=0;char *v=strchr(b,'\t');if(!v)goto bad;*v++=0;if(!strcmp(b,"version")){if(version++||strcmp(v,"1"))goto bad;}else if(!strcmp(b,"active")){if(strcmp(v,"0")&&strcmp(v,"1"))goto bad;c.active=!strcmp(v,"1");}else if(!strcmp(b,"default")){if(strcmp(v,"block")&&strcmp(v,"system")&&strcmp(v,"upstream"))goto bad;c.fallback=act(v);}else if(!strcmp(b,"interface")){if(*v&&!ifacevalid(v))goto bad;snprintf(c.iface,sizeof c.iface,"%s",v);}else if(!strcmp(b,"dns")){unsigned char a[16];if(*v&&!address(v,a))goto bad;if(strlen(v)>=sizeof c.dns)goto bad;snprintf(c.dns,sizeof c.dns,"%s",v);}else if(!strcmp(b,"gateway")){unsigned char a[16];if(*v&&address(v,a)!=AF_INET)goto bad;if(strlen(v)>=sizeof c.gateway)goto bad;snprintf(c.gateway,sizeof c.gateway,"%s",v);}else if(!strcmp(b,"upstream")){int p=number(v,65535);if(p<0||p==PORT)goto bad;c.upstream=(unsigned)p;}else if(!strcmp(b,"rule")){if(c.n>=LIMIT)goto bad;char *s=strchr(v,'\t');if(!s)goto bad;*s++=0;if(strcmp(v,"direct")&&strcmp(v,"upstream")&&strcmp(v,"block"))goto bad;struct rule*r=&c.rules[c.n++];r->a=act(v);if(!ruleparse(r,s))goto bad;}else goto bad;if(++seen>LIMIT+8)goto bad;}if(ferror(f)||version!=1)goto bad;c.valid=1;fclose(f);return c;bad:fclose(f);return (struct config){0};}
static int prefix(const unsigned char*a,const unsigned char*b,int bits){int n=bits/8,r=bits%8;return !memcmp(a,b,(size_t)n)&&(!r||!((a[n]^b[n])&(0xff<<(8-r))));}
static int hostmatch(const char*h,size_t n,const struct rule*r){size_t k=strlen(r->name);if(r->wild)return !strcmp(h,r->name)||(n>k+1&&h[n-k-1]=='.'&&!strcmp(h+n-k,r->name));return !strcmp(h,r->name)||(n==k+4&&!strncmp(h,"www.",4)&&!strcmp(h+4,r->name));}
static enum action policy(const struct config*c,const char*h){if(!c->valid||!c->active)return BLOCK;unsigned char ip[16];int f=address(h,ip);size_t n=strlen(h);for(int i=0;i<c->n;i++){const struct rule*r=&c->rules[i];if(f){if(r->family==f&&prefix(ip,r->ip,r->bits))return r->a;}else if(!r->family&&hostmatch(h,n,r))return r->a;}return c->fallback;}
static int publicip(int f,const unsigned char*p){if(f==AF_INET)return p[0]!=0&&p[0]!=10&&p[0]!=127&&p[0]<224&&!(p[0]==169&&p[1]==254)&&!(p[0]==172&&p[1]>=16&&p[1]<=31)&&!(p[0]==192&&p[1]==168)&&!(p[0]==100&&p[1]>=64&&p[1]<=127)&&!(p[0]==198&&(p[1]==18||p[1]==19));return f==AF_INET6&&(p[0]&0xe0)==0x20;}
static int connectip(int family,const unsigned char*ip,unsigned port,const char*iface){int fd=socket(family,SOCK_STREAM,IPPROTO_TCP);if(fd<0)return -1;timeout(fd,10);if(iface){
#ifdef __APPLE__
struct ifaddrs *list=NULL;int ready=0;if(getifaddrs(&list)==0){for(struct ifaddrs*i=list;i;i=i->ifa_next)if(i->ifa_name&&!strcmp(i->ifa_name,iface)&&i->ifa_addr&&i->ifa_addr->sa_family==family&&(i->ifa_flags&IFF_UP)&&(i->ifa_flags&IFF_RUNNING))ready=1;freeifaddrs(list);}if(!ready)goto bad;unsigned idx=if_nametoindex(iface),actual=0;socklen_t len=sizeof actual;int level=family==AF_INET?IPPROTO_IP:IPPROTO_IPV6,opt=family==AF_INET?IP_BOUND_IF:IPV6_BOUND_IF;if(!idx||setsockopt(fd,level,opt,&idx,sizeof idx)||getsockopt(fd,level,opt,&actual,&len)||actual!=idx)goto bad;
#else
(void)iface;goto bad;
#endif
}struct sockaddr_storage ss={0};socklen_t sl;if(family==AF_INET){struct sockaddr_in*a=(void*)&ss;a->sin_family=AF_INET;a->sin_port=htons((uint16_t)port);memcpy(&a->sin_addr,ip,4);sl=sizeof *a;}else{struct sockaddr_in6*a=(void*)&ss;a->sin6_family=AF_INET6;a->sin6_port=htons((uint16_t)port);memcpy(&a->sin6_addr,ip,16);sl=sizeof *a;}
#ifdef __APPLE__
((struct sockaddr*)&ss)->sa_len=sl;
#endif
int flags=fcntl(fd,F_GETFL);if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0)goto bad;if(connect(fd,(struct sockaddr*)&ss,sl)<0){if(errno!=EINPROGRESS)goto bad;struct pollfd p={fd,POLLOUT,0};if(poll(&p,1,5000)<=0)goto bad;int e=0;socklen_t l=sizeof e;if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&l)||e)goto bad;}if(fcntl(fd,F_SETFL,flags)<0)goto bad;return fd;bad:close(fd);return -1;}
/* DNS over TCP bound to physical interface. Strict response/question/owner checks;
 * follows CNAME by querying the canonical name, never accepts unrelated glue. */
static unsigned u16(const unsigned char*p){return ((unsigned)p[0]<<8)|p[1];}
static int dnsname(const unsigned char*b,size_t n,size_t*pos,char*out){size_t p=*pos,o=0,end=0;int jumped=0;for(int steps=0;steps<128;steps++){if(p>=n)return 0;unsigned l=b[p++];if((l&192)==192){if(p>=n)return 0;size_t q=((l&63)<<8)|b[p++];if(q>=p-2)return 0;if(!jumped)end=p;jumped=1;p=q;continue;}if(l>63||p+l>n)return 0;if(!l){out[o]=0;*pos=jumped?end:p;return o>0;}if(o){if(o>=253)return 0;out[o++]='.';}if(o+l>253)return 0;for(unsigned i=0;i<l;i++){unsigned char c=b[p++];if(!(isalnum(c)||c=='-')||c>127)return 0;out[o++]=(char)tolower(c);}}return 0;}
struct result {unsigned char ips[16][16];int n;char cname[256];};
static int dnsparse(const unsigned char*b,size_t n,unsigned id,const char*host,unsigned type,struct result*r){if(n<12||u16(b)!=id||(b[2]&0xfa)!=0x80||(b[3]&15)||u16(b+4)!=1)return 0;size_t p=12;char name[256];if(!dnsname(b,n,&p,name)||strcmp(name,host)||p+4>n||u16(b+p)!=type||u16(b+p+2)!=1)return 0;p+=4;unsigned count=u16(b+6);if(count>256)return 0;for(unsigned i=0;i<count;i++){if(!dnsname(b,n,&p,name)||p+10>n)return 0;unsigned t=u16(b+p),cl=u16(b+p+2),len=u16(b+p+8);p+=10;if(p+len>n)return 0;if(cl==1&&!strcmp(name,host)){if(t==type&&len==(type==1?4u:16u)&&r->n<16)memcpy(r->ips[r->n++],b+p,len);if(t==5){size_t q=p;if(!dnsname(b,n,&q,r->cname)||q!=p+len)return 0;}}p+=len;}return 1;}
static int dnsquery_udp(const struct config*c,const char*h,unsigned type,struct result*r){
 unsigned char ip[16];int fam=address(c->dns,ip);if(!fam||!c->iface[0])return 0;
 int fd=socket(fam,SOCK_DGRAM,IPPROTO_UDP);if(fd<0)return 0;
 fcntl(fd,F_SETFD,FD_CLOEXEC);timeout(fd,2);
#ifdef __APPLE__
 unsigned idx=if_nametoindex(c->iface);
 int level=fam==AF_INET?IPPROTO_IP:IPPROTO_IPV6,opt=fam==AF_INET?IP_BOUND_IF:IPV6_BOUND_IF;
 if(!idx||setsockopt(fd,level,opt,&idx,sizeof idx)){close(fd);return 0;}
#else
 close(fd);return 0;
#endif
 struct sockaddr_storage ss={0};socklen_t sl;
 if(fam==AF_INET){struct sockaddr_in*a=(void*)&ss;a->sin_family=AF_INET;a->sin_port=htons(53);memcpy(&a->sin_addr,ip,4);sl=sizeof *a;}
 else{struct sockaddr_in6*a=(void*)&ss;a->sin6_family=AF_INET6;a->sin6_port=htons(53);memcpy(&a->sin6_addr,ip,16);sl=sizeof *a;}
#ifdef __APPLE__
 ((struct sockaddr*)&ss)->sa_len=sl;
#endif
 unsigned char q[512]={0};unsigned id=(unsigned)arc4random()&65535;
 q[0]=id>>8;q[1]=id;q[2]=1;q[5]=1;size_t p=12;const char*s=h;
 while(*s){const char*d=strchr(s,'.');size_t l=d?(size_t)(d-s):strlen(s);if(!l||l>63||p+l+6>=sizeof q){close(fd);return 0;}q[p++]=(unsigned char)l;memcpy(q+p,s,l);p+=l;if(!d)break;s=d+1;}
 q[p++]=0;q[p++]=0;q[p++]=(unsigned char)type;q[p++]=0;q[p++]=1;
 if(sendto(fd,q,p,0,(struct sockaddr*)&ss,sl)!=(ssize_t)p){close(fd);return 0;}
 unsigned char b[4096];ssize_t n=recv(fd,b,sizeof b,0);close(fd);
 return n>0&&dnsparse(b,(size_t)n,id,h,type,r);
}
static int dnsquery(const struct config*c,const char*h,unsigned type,struct result*r){if(dnsquery_udp(c,h,type,r))return 1;unsigned char ip[16];int fam=address(c->dns,ip);if(!fam||!c->iface[0])return 0;int fd=connectip(fam,ip,53,c->iface);if(fd<0)return 0;unsigned char q[512]={0};unsigned id=(unsigned)arc4random()&65535;q[2]=id>>8;q[3]=id;q[4]=1;q[7]=1;size_t p=14;const char*s=h;while(*s){const char*d=strchr(s,'.');size_t l=d?(size_t)(d-s):strlen(s);if(!l||l>63){close(fd);return 0;}q[p++]=(unsigned char)l;memcpy(q+p,s,l);p+=l;if(!d)break;s=d+1;}q[p++]=0;q[p++]=0;q[p++]=(unsigned char)type;q[p++]=0;q[p++]=1;q[0]=(p-2)>>8;q[1]=(p-2)&255;unsigned char len[2],b[16384];int ok=writeall(fd,q,p)&&readn(fd,len,2);size_t n=ok?u16(len):0;ok=ok&&n<=sizeof b&&readn(fd,b,n)&&dnsparse(b,n,id,h,type,r);close(fd);return ok;}
static void try_add_route(const struct config*c,const char*ip){
 if(!c->gateway[0]||!c->iface[0])return;
 const char*helper="/Library/Application Support/DirectRoute3/route-helper";
 if(access(helper,X_OK)!=0)return;
 pid_t pid=fork();
 if(pid==0){char*args[]={(char*)helper,"add",(char*)ip,(char*)c->gateway,(char*)c->iface,NULL};execv(helper,args);_exit(127);}
 if(pid>0){int st=0;waitpid(pid,&st,0);if(WIFEXITED(st)&&WEXITSTATUS(st)==0){
  char logp[1024];const char*slash=strrchr(path,'/');
  if(slash&&(size_t)(slash-path)<sizeof logp-32){size_t d=(size_t)(slash-path);memcpy(logp,path,d);snprintf(logp+d,sizeof logp-d,"/dynamic-routes.txt");int dfd=open(logp,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);if(dfd>=0){char line[32];int ln=snprintf(line,sizeof line,"%s\n",ip);if(ln>0){ssize_t w=write(dfd,line,(size_t)ln);(void)w;}close(dfd);}}
 }else{dr_log("ERR","route-helper add failed");}}
}
static int connect_direct_v4_or_v6(const struct config*c,int family,const unsigned char*ip,unsigned port){
 int fd=connectip(family,ip,port,c->iface);
 if(fd<0&&family==AF_INET&&c->gateway[0]){
  char text[INET_ADDRSTRLEN];
  if(inet_ntop(AF_INET,ip,text,sizeof text)){try_add_route(c,text);fd=connectip(family,ip,port,c->iface);}
 }
 return fd;
}
static int directhost(const struct config*c,const char*h,unsigned port){if(!ifacevalid(c->iface))return -1;unsigned char ip[16];int family=address(h,ip);if(family)return publicip(family,ip)?connect_direct_v4_or_v6(c,family,ip,port):-1;for(int k=0;k<2;k++){unsigned type=k?28:1;family=k?AF_INET6:AF_INET;char host[256];snprintf(host,sizeof host,"%s",h);for(int depth=0;depth<5;depth++){struct result r={0};if(!dnsquery(c,host,type,&r))break;for(int i=0;i<r.n;i++){if(!publicip(family,r.ips[i]))continue;/* Explicit numeric block/upstream rules take precedence over a DNS result. */char text[INET6_ADDRSTRLEN];if(!inet_ntop(family,r.ips[i],text,sizeof text))continue;int blocked=0;for(int j=0;j<c->n;j++){const struct rule*z=&c->rules[j];if(z->family==family&&prefix(r.ips[i],z->ip,z->bits)){blocked=z->a!=DIRECT;break;}}if(blocked)continue;int fd=connect_direct_v4_or_v6(c,family,r.ips[i],port);if(fd>=0)return fd;}if(!r.cname[0]||!strcmp(host,r.cname))break;for(int j=0;j<c->n;j++){const struct rule*z=&c->rules[j];if(!z->family&&hostmatch(r.cname,strlen(r.cname),z)){if(z->a!=DIRECT)return -1;break;}} snprintf(host,sizeof host,"%s",r.cname);}}
 /* Fallback to system resolver if interface-bound TCP/53 DNS fails, still binding the TCP socket to c->iface. */
 struct addrinfo hints={0},*res=NULL;hints.ai_socktype=SOCK_STREAM;
 if(getaddrinfo(h,NULL,&hints,&res)==0){
  for(struct addrinfo*a=res;a;a=a->ai_next){
   const unsigned char*ip=NULL;
   if(a->ai_family==AF_INET)ip=(void*)&((struct sockaddr_in*)a->ai_addr)->sin_addr;
   else if(a->ai_family==AF_INET6)ip=(void*)&((struct sockaddr_in6*)a->ai_addr)->sin6_addr;
   else continue;
   if(!publicip(a->ai_family,ip))continue;
   int blocked=0;
   for(int j=0;j<c->n;j++){const struct rule*z=&c->rules[j];if(z->family==a->ai_family&&prefix(ip,z->ip,z->bits)){blocked=z->a!=DIRECT;break;}}
   if(blocked)continue;
   int fd=connect_direct_v4_or_v6(c,a->ai_family,ip,port);
   if(fd>=0){freeaddrinfo(res);return fd;}
  }
  freeaddrinfo(res);
 }
 return -1;}
static int systemhost(const char*h,unsigned port){struct addrinfo hints={0},*res=NULL;hints.ai_socktype=SOCK_STREAM;char p[8];snprintf(p,sizeof p,"%u",port);if(getaddrinfo(h,p,&hints,&res))return -1;int fd=-1,i=0;for(struct addrinfo*a=res;a&&i++<8;a=a->ai_next){const unsigned char*ip;if(a->ai_family==AF_INET)ip=(void*)&((struct sockaddr_in*)a->ai_addr)->sin_addr;else if(a->ai_family==AF_INET6)ip=(void*)&((struct sockaddr_in6*)a->ai_addr)->sin6_addr;else continue;if(!publicip(a->ai_family,ip))continue;fd=connectip(a->ai_family,ip,port,NULL);if(fd>=0)break;}freeaddrinfo(res);return fd;}
static int upstream(const struct config*c,const char*h,unsigned port){if(!c->upstream)return -1;unsigned char ip[4]={127,0,0,1};int fd=connectip(AF_INET,ip,c->upstream,NULL);if(fd<0)return -1;unsigned char hello[]={5,1,0},auth[2],b[264]={5,1,0,3},r[4];size_t n=strlen(h);b[4]=(unsigned char)n;memcpy(b+5,h,n);b[5+n]=port>>8;b[6+n]=port;if(!writeall(fd,hello,3)||!readn(fd,auth,2)||auth[0]!=5||auth[1]!=0||!writeall(fd,b,n+7)||!readn(fd,r,4)||r[0]!=5||r[1]||r[2])goto bad;unsigned l=r[3]==1?4:r[3]==4?16:0;unsigned char x;if(r[3]==3){if(!readn(fd,&x,1))goto bad;l=x;}if(!l||!readn(fd,b,l+2))goto bad;return fd;bad:close(fd);return -1;}
static void reply(int fd,int status){unsigned char b[]={5,(unsigned char)status,0,1,0,0,0,0,0,0};writeall(fd,b,sizeof b);}
static void relay(int a,int b,const struct config*c,const char*h,enum action action){alarm(0);struct pollfd p[2]={{a,POLLIN,0},{b,POLLIN,0}};int idle=0;struct stat st0={0};stat(path,&st0);while(p[0].fd>=0||p[1].fd>=0){struct stat st={0};if(stat(path,&st)!=0||st.st_mtime!=st0.st_mtime||st.st_size!=st0.st_size){struct config now=load();if(policy(&now,h)!=action||memcmp(c,&now,sizeof now))break;st0=st;}if(getppid()==1)break;int n=poll(p,2,2000);if(n<0){if(errno==EINTR)continue;break;}if(!n){if(++idle>=90)break;continue;}idle=0;for(int i=0;i<2;i++){if(p[i].fd<0||!p[i].revents)continue;unsigned char buf[16384];int to=i?a:b;ssize_t z=recv(p[i].fd,buf,sizeof buf,0);if(z<=0){shutdown(to,SHUT_WR);p[i].fd=-1;}else if(!writeall(to,buf,(size_t)z))return;}}}
static void socks(int fd){unsigned char n,m[255],b[4],p[2],ip[16];char h[256]={0};if(!readn(fd,&n,1)||!n||!readn(fd,m,n))return;int yes=0;for(int i=0;i<n;i++)if(!m[i])yes=1;unsigned char auth[]={5,yes?0:255};if(!writeall(fd,auth,2)||!yes)return;if(!readn(fd,b,4)||b[0]!=5||b[2]||b[1]!=1){reply(fd,7);return;}if(b[3]==3){if(!readn(fd,&n,1)||!n||!readn(fd,h,n)||strlen(h)!=n){reply(fd,8);return;}unsigned char raw[16];if(!address(h,raw)&&!hostvalid(h)){reply(fd,8);return;}}else if(b[3]==1||b[3]==4){int family=b[3]==1?AF_INET:AF_INET6;if(!readn(fd,ip,b[3]==1?4:16)||!inet_ntop(family,ip,h,sizeof h))return;}else{reply(fd,8);return;}if(!readn(fd,p,2))return;unsigned port=u16(p);struct config c=load();enum action a=policy(&c,h);if(!port||a==BLOCK){reply(fd,2);return;}int up=a==DIRECT?directhost(&c,h,port):a==UPSTREAM?upstream(&c,h,port):systemhost(h,port);if(up<0){dr_log("ERR",a==DIRECT?"directhost connect failed":"upstream/system connect failed");reply(fd,4);return;}struct config now=load();if(policy(&now,h)!=a||memcmp(&now,&c,sizeof c)){close(up);reply(fd,2);return;}reply(fd,0);relay(fd,up,&c,h,a);close(up);}
/* Only selected destinations enter the local gateway. Others retain OS routing.
 * No DNS resolution inside PAC, no DIRECT fallback for a matched rule. */
static int pacbody(char *body,size_t cap,const struct config*c){
 size_t used=0;
#define ADD(...) do {int n=snprintf(body+used,cap-used,__VA_ARGS__);if(n<0||(size_t)n>=cap-used)return 0;used+=(size_t)n;}while(0)
 ADD("function drIP(h){h=h.toLowerCase();if(h.charAt(0)=='['&&h.slice(-1)==']')h=h.slice(1,-1);var a=h.split('.'),i,v,out=[];if(h.indexOf(':')<0){if(a.length!=4)return null;for(i=0;i<4;i++){if(!/^[0-9]{1,3}$/.test(a[i]))return null;v=Number(a[i]);if(v>255)return null;out.push(v);}return out;}if(h.indexOf('.')>=0){var j=h.lastIndexOf(':'),b=drIP(h.slice(j+1));if(!b||b.length!=4)return null;h=h.slice(0,j+1)+(b[0]*256+b[1]).toString(16)+':'+(b[2]*256+b[3]).toString(16);}var halves=h.split('::');if(halves.length>2)return null;var l=halves[0]?halves[0].split(':'):[],r=halves.length==2&&halves[1]?halves[1].split(':'):[];if(halves.length==1&&l.length!=8||halves.length==2&&l.length+r.length>=8)return null;while(l.length+r.length<8)l.push('0');a=l.concat(r);for(i=0;i<a.length;i++){if(!/^[0-9a-f]{1,4}$/.test(a[i]))return null;v=parseInt(a[i],16);out.push(v>>8,v&255);}return out;}\n");
 ADD("function drPrefix(a,b,n){if(!a||a.length!=b.length)return false;for(var i=0;n>0;i++,n-=8){var m=n>=8?255:(255<<(8-n))&255;if((a[i]&m)!=(b[i]&m))return false;}return true;}\n");
 ADD("function drHost(h,d,w){if(w)return h==d||(h.length>d.length+1&&h.slice(-(d.length+1))=='.'+d);return h==d||h=='www.'+d;}\n");
 ADD("function FindProxyForURL(url,host){var h=host.toLowerCase().replace(/\\.$/,'');var a=drIP(h);\n");
 /* Invalid/inactive policy fails closed for clients still using the PAC. */
 if(!c->valid||!c->active){ADD("return 'SOCKS5 127.0.0.1:18764; SOCKS 127.0.0.1:18764';}\n");return 1;}
 for(int i=0;i<c->n;i++){const struct rule*r=&c->rules[i];if(r->family){ADD("if(drPrefix(a,[");for(int j=0;j<(r->family==AF_INET?4:16);j++)ADD("%s%u",j?",":"",r->ip[j]);ADD("],%d))",r->bits);}else{ADD("if(!a&&drHost(h,'%s',%d))",r->name,r->wild);}ADD("return 'SOCKS5 127.0.0.1:18764; SOCKS 127.0.0.1:18764';\n");}
 ADD("return '%s';}\n",c->fallback==SYSTEM?"DIRECT":"SOCKS5 127.0.0.1:18764; SOCKS 127.0.0.1:18764");return 1;
#undef ADD
}
static void pac(int fd){char req[8192]="G";size_t n=1;while(n<sizeof req-1){if(!readn(fd,req+n,1))return;n++;if(n>=4&&!memcmp(req+n-4,"\r\n\r\n",4))break;}req[n]=0;char *q=req+strlen("GET /proxy.pac");int valid=!strncmp(req,"GET /proxy.pac",strlen("GET /proxy.pac"));if(valid&&*q=='?'){q++;while(isalnum((unsigned char)*q)||*q=='-'||*q=='=')q++;}int host_ok=(strcasestr(req,"\r\nHost: 127.0.0.1:18764\r\n")!=NULL);if(!valid||!host_ok||strncmp(q," HTTP/",6)){const char*x="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";writeall(fd,x,strlen(x));return;}char body[131072];struct config c=load();if(!pacbody(body,sizeof body,&c))return;char header[320];int z=snprintf(header,sizeof header,"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",strlen(body));if(z>0&&writeall(fd,header,(size_t)z))writeall(fd,body,strlen(body));}
int main(int argc,char**argv){if(argc<2)return 2;path=argv[1];if(argc==3&&!strcmp(argv[2],"pac")){char body[131072];struct config c=load();if(!pacbody(body,sizeof body,&c))return 2;fputs(body,stdout);return c.valid?0:2;}if(argc==3&&!strcmp(argv[2],"validate"))return load().valid?0:2;if(argc==4&&!strcmp(argv[2],"match")){char h[256];if(strlen(argv[3])>=sizeof h)return 2;snprintf(h,sizeof h,"%s",argv[3]);unsigned char ip[16];if(!address(h,ip)&&!hostvalid(h))return 2;struct config c=load();puts((const char*[]){"block","direct","system","upstream"}[policy(&c,h)]);return c.valid?0:2;}if(argc==5&&!strcmp(argv[2],"probe")){char h[256];if(strlen(argv[3])>=sizeof h)return 2;snprintf(h,sizeof h,"%s",argv[3]);unsigned char raw[16];if(!address(h,raw)&&!hostvalid(h))return 2;int port=number(argv[4],65535);if(port<=0)return 2;signal(SIGPIPE,SIG_IGN);alarm(35);struct config c=load();enum action a=policy(&c,h);if(a!=DIRECT){puts("Probe only allowed for a saved Direct rule.");return 2;}int fd=directhost(&c,h,(unsigned)port);if(fd<0){puts("Direct TCP attempt failed; no fallback used. DNS, interface, VPN policy or remote port may be responsible.");return 1;}struct sockaddr_storage peer={0},local={0};socklen_t pl=sizeof peer,ll=sizeof local;char p[NI_MAXHOST],l[NI_MAXHOST];if(getpeername(fd,(void*)&peer,&pl)||getsockname(fd,(void*)&local,&ll)||getnameinfo((void*)&peer,pl,p,sizeof p,NULL,0,NI_NUMERICHOST)||getnameinfo((void*)&local,ll,l,sizeof l,NULL,0,NI_NUMERICHOST)){close(fd);return 1;}printf("TCP connected; requested and checked bound interface: %s\nLocal source: %s\nRemote peer: %s\nNot packet capture or public egress-IP proof.\n",c.iface,l,p);close(fd);return 0;}if(argc!=2||geteuid()==0)return 2;signal(SIGPIPE,SIG_IGN);signal(SIGTERM,halt);signal(SIGINT,halt);int fd=socket(AF_INET,SOCK_STREAM,0),one=1;if(fd<0)return 1;fcntl(fd,F_SETFD,FD_CLOEXEC);setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);struct sockaddr_in s={0};s.sin_family=AF_INET;s.sin_port=htons(PORT);s.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
#ifdef __APPLE__
s.sin_len=sizeof s;
#endif
if(bind(fd,(void*)&s,sizeof s)||listen(fd,32)){dr_log("ERR","loopback bind/listen failed");perror("loopback");return 1;}pid_t children[CHILDREN]={0};while(!stop){for(int i=0;i<CHILDREN;i++)if(children[i]&&waitpid(children[i],NULL,WNOHANG)>0)children[i]=0;struct pollfd p={fd,POLLIN,0};if(poll(&p,1,1000)<=0)continue;if(stop)break;int client=accept(fd,NULL,NULL);if(client<0)continue;fcntl(client,F_SETFD,FD_CLOEXEC);int slot=-1;for(int i=0;i<CHILDREN;i++)if(!children[i]){slot=i;break;}if(slot>=0){pid_t pid=fork();if(!pid){close(fd);signal(SIGTERM,SIG_DFL);signal(SIGINT,SIG_DFL);timeout(client,10);alarm(40);unsigned char first;if(readn(client,&first,1)){if(first==5)socks(client);else if(first=='G')pac(client);}close(client);_exit(0);}if(pid>0)children[slot]=pid;}close(client);}close(fd);for(int i=0;i<CHILDREN;i++)if(children[i])kill(children[i],SIGTERM);for(int i=0;i<CHILDREN;i++)if(children[i])waitpid(children[i],NULL,0);return 0;}
