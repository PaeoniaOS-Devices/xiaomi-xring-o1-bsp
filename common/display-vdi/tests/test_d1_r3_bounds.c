/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_drm.h"
#include "dijun_sys.h"
#include <stdio.h>
#include <assert.h>
#include <errno.h>
static size_t chunk; static int bad;
#include <string.h>
static char data[9000]; static size_t pos,len; static int warned;
int dijun_sys_open_ro(const char *path){(void)path;return 100;}
long dijun_sys_read(int fd,char *s,size_t n){
 (void)fd;
 if(bad && pos==4095){errno=EIO; return -1;}
 if(n>chunk)n=chunk;
 if(n>len-pos)n=len-pos;
 memcpy(s,data+pos,n);pos+=n;return n;
}
int dijun_sys_close(int fd){(void)fd;return 0;}
void dijun_sys_log(const char *s){if(strstr(s,"conf-truncated")) warned++;}
void dijun_sys_hilog_mirror(int slot,int level,uint32_t ms,const char *s){(void)slot;(void)level;(void)ms;(void)s;}
static void check(int valid,unsigned value){
 struct dijun_vdi_ltpo_conf cfg;
 pos=0;warned=0;
 dijun_vdi_ltpo_read_conf(&cfg);
 assert(cfg.conf_present==valid && cfg.has_mode_down_debounce_ms==valid);
 assert(!valid || cfg.mode_down_debounce_ms==value);
 assert(warned==(len>4095));
 printf("chunk=%zu eio=%d ",chunk,bad);
 printf("bytes=%zu read=%zu warned=%d present=%d debounce_flag=%d debounce=%u\n",len,pos,warned,cfg.conf_present,cfg.has_mode_down_debounce_ms,cfg.mode_down_debounce_ms);
}
int main(void){
 len=fread(data,1,sizeof(data),stdin);
 assert(len==635);
 for(chunk=1;chunk<4096;chunk*=8) check(1,0);
 const size_t chunks[]={1,17,37,4096};
 for(size_t k=0;k<4;k++){
  chunk=chunks[k];
  for(int nl=0;nl<=1;nl++){
   const char *key=nl?"\nmode_down_debounce_ms=12345\n":"\nmode_down_debounce_ms=12345";
   for(len=4095;len<=4098;len++){
    memset(data,'#',len);memcpy(data+len-strlen(key),key,strlen(key));
    check(len<=4095,12345);
    if(len==4095){bad=1;check(0,0);bad=0;}
   }
  }
 }
 return 0;
}
