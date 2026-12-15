#define main engine_main
#include "../source/engine.c"
#undef main
#include <assert.h>
int main(void){
 unsigned char b[]={0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0,1,'a',3,'c','o','m',0,0,1,0,1,0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,1,2,3,4};
 struct result r={0};assert(dnsparse(b,sizeof b,0x1234,"a.com",1,&r)&&r.n==1&&r.ips[0][3]==4);r=(struct result){0};assert(!dnsparse(b,sizeof b,0x1235,"a.com",1,&r));assert(!dnsparse(b,sizeof b,0x1234,"b.com",1,&r));
 for(size_t n=0;n<sizeof b;n++){r=(struct result){0};assert(!dnsparse(b,n,0x1234,"a.com",1,&r));}
 unsigned char loop[]={0xc0,0};size_t pos=0;char out[256];assert(!dnsname(loop,sizeof loop,&pos,out));
 unsigned char fuzz[256];srand(1);for(int i=0;i<100000;i++){size_t n=(size_t)(rand()%256);for(size_t j=0;j<n;j++)fuzz[j]=(unsigned char)rand();pos=0;dnsname(fuzz,n,&pos,out);r=(struct result){0};dnsparse(fuzz,n,0x1234,"a.com",1,&r);}
 puts("DNS parser: valid response, wrong ID/question, all truncations, pointer loop, 100000 random inputs passed.");return 0;
}
