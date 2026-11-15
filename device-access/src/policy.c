#include "core.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static const char *live_opt_str(struct json_object *d,const char *key,size_t max_len,int is_ipv4)
{
 if(!d) return NULL;
 const char *s=core_str(d,key);
 if(!s[0] || !core_text(s,max_len)) return NULL;
 if(is_ipv4 && !core_ipv4(s)) return NULL;
 return s;
}
static int live_opt_i64(struct json_object *d,const char *key,long long max_val,long long *out)
{
 if(d && core_has(d,key) && core_number(d,key,0,max_val,0)) { *out=core_ll(d,key); return 1; }
 return 0;
}
static int str_differs(sqlite3_stmt *s,int col,const char *val)
{
 if(!val) return 0;
 if(sqlite3_column_type(s,col)==SQLITE_NULL) return 1;
 const char *old=(const char *)sqlite3_column_text(s,col);
 return !old || strcmp(old,val)!=0;
}
static int i64_differs(sqlite3_stmt *s,int col,int has,long long val)
{
 if(!has) return 0;
 if(sqlite3_column_type(s,col)==SQLITE_NULL) return 1;
 return sqlite3_column_int64(s,col)!=val;
}
static void bind_opt_str(sqlite3_stmt *s,int idx,const char *val)
{
 if(val) sqlite3_bind_text(s,idx,val,-1,SQLITE_TRANSIENT);
 else sqlite3_bind_null(s,idx);
}
static void bind_opt_i64(sqlite3_stmt *s,int idx,int has,long long val)
{
 if(has) sqlite3_bind_int64(s,idx,val);
 else sqlite3_bind_null(s,idx);
}
int policy_record_live(struct odac *c,const char *mac,struct json_object *d,int strict)
{
 char nmac[18];
 if(core_mac_normalize(mac,nmac)) return -1;
 static const char *const skeys[6]={"hostname","ipv4","ipv6","access_type","ssid","interface"};
 static const size_t smax[6]={255,15,64,32,64,32};
 const char *strs[6];
 for(int i=0;i<6;i++) strs[i]=live_opt_str(d,skeys[i],smax[i],i==1);
 long long ls=0,up=0,dn=0;
 int has_ls=live_opt_i64(d,"last_seen",ODAC_TIME_MAX,&ls);
 if(d && core_bool(d,"online") && (!has_ls || RT(c)->now>ls)) { ls=RT(c)->now; has_ls=1; }
 int has_up=live_opt_i64(d,"upload_bytes",INT64_MAX,&up);
 int has_dn=live_opt_i64(d,"download_bytes",INT64_MAX,&dn);

 sqlite3_stmt *s=db_prepare(c,"SELECT hostname,ipv4,ipv6,access_type,ssid,interface,last_seen,upload_bytes,download_bytes FROM devices WHERE mac=?");
 if(!s) return -1;
 sqlite3_bind_text(s,1,nmac,-1,SQLITE_TRANSIENT);
 int step=sqlite3_step(s);
 if(step==SQLITE_ROW) {
  if(!d) { sqlite3_finalize(s); return 0; }
  int changed=0;
  for(int i=0;i<6;i++) if(str_differs(s,i,strs[i])) changed=1;
  if(i64_differs(s,7,has_up,up) || i64_differs(s,8,has_dn,dn)) changed=1;
  int ls_due=has_ls && (sqlite3_column_type(s,6)==SQLITE_NULL || (ls>sqlite3_column_int64(s,6) && ls-sqlite3_column_int64(s,6)>=ODAC_REFRESH_SECONDS));
  sqlite3_finalize(s);
  if(!changed && !ls_due) return 0;
  s=db_prepare(c,"UPDATE devices SET hostname=COALESCE(?,hostname),ipv4=COALESCE(?,ipv4),ipv6=COALESCE(?,ipv6),access_type=COALESCE(?,access_type),ssid=COALESCE(?,ssid),interface=COALESCE(?,interface),last_seen=CASE WHEN ? IS NULL THEN last_seen WHEN last_seen IS NULL OR ? > last_seen THEN ? ELSE last_seen END,upload_bytes=COALESCE(?,upload_bytes),download_bytes=COALESCE(?,download_bytes) WHERE mac=?");
  if(!s) return -1;
  for(int i=0;i<6;i++) bind_opt_str(s,i+1,strs[i]);
  bind_opt_i64(s,7,has_ls,ls); bind_opt_i64(s,8,has_ls,ls); bind_opt_i64(s,9,has_ls,ls);
  bind_opt_i64(s,10,has_up,up); bind_opt_i64(s,11,has_dn,dn);
  sqlite3_bind_text(s,12,nmac,-1,SQLITE_TRANSIENT);
  int rc=sqlite3_step(s); sqlite3_finalize(s);
  return rc==SQLITE_DONE?0:-1;
 }
 sqlite3_finalize(s);
 if(step!=SQLITE_DONE) { core_close_gate(c); return -1; }
 int n=db_scalar(c,"SELECT count(*) FROM devices",0);
 if(n<0) return -1;
 if(n>=c->config.max_devices) return strict?-1:0;
 if(d && !has_ls) { ls=RT(c)->now; has_ls=1; }
 s=db_prepare(c,"INSERT INTO devices(mac,first_seen,hostname,ipv4,ipv6,access_type,ssid,interface,last_seen,upload_bytes,download_bytes) VALUES(?,?,?,?,?,?,?,?,?,?,?)");
 int rc=SQLITE_ERROR;
 if(s) {
  sqlite3_bind_text(s,1,nmac,-1,SQLITE_TRANSIENT); sqlite3_bind_int64(s,2,RT(c)->now);
  for(int i=0;i<6;i++) bind_opt_str(s,3+i,strs[i]);
  bind_opt_i64(s,9,has_ls,ls); bind_opt_i64(s,10,has_up,up); bind_opt_i64(s,11,has_dn,dn);
  rc=sqlite3_step(s);
 }
 sqlite3_finalize(s); return rc==SQLITE_DONE?0:-1;
}
int policy_record(struct odac *c,const char *mac) { return policy_record_live(c,mac,NULL,1); }
void policy_sync(struct odac *c,struct json_object *live)
{
 if(!live || !json_object_array_length(live)) return;
 if(db_exec(c,"BEGIN IMMEDIATE")) return;
 int ok=1;
 for(size_t i=0;i<json_object_array_length(live);i++) {
  struct json_object *item=json_object_array_get_idx(live,i);
  char mac[18];
  if(!core_mac_normalize(core_str(item,"mac"),mac) && policy_record_live(c,mac,item,0)) { ok=0; break; }
 }
 db_exec(c,ok?"COMMIT":"ROLLBACK");
}
int policy_kind(struct odac *c,const char *mac,time_t *expires)
{
 sqlite3_stmt *s=db_prepare(c,"SELECT policy,expires_at FROM device_policies WHERE mac=?"); int kind=0;
 *expires=0;
 if(!s) { core_close_gate(c); return -1; }
 sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT);
 int rc=sqlite3_step(s);
 if(rc==SQLITE_ROW) {
  *expires=sqlite3_column_int64(s,1);
  const char *p=(const char *)sqlite3_column_text(s,0);
  if(!strcmp(p,"BLACKLIST")) kind=2;
  else if(!strcmp(p,"WHITELIST")) kind=1;
  else if(strcmp(p,"NONE")) kind=-1;
  if(*expires && *expires<=RT(c)->now) kind=kind==POLICY_WHITELIST?POLICY_EXPIRED:POLICY_NONE;
 }
 sqlite3_finalize(s); if(rc!=SQLITE_ROW && rc!=SQLITE_DONE) { core_close_gate(c); return -1; } return kind;
}
int policy_rates(struct odac *c,const char *mac,int user,int *up,int *down)
{
 *up=c->config.upload_kbps; *down=c->config.download_kbps;
 const char *sqls[]={"SELECT upload_kbps,download_kbps FROM users WHERE id=?","SELECT upload_kbps,download_kbps FROM device_policies WHERE mac=?"};
 for(int i=0;i<2;i++) {
  sqlite3_stmt *s=db_prepare(c,sqls[i]); if(!s) return -1;
  if(i) sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT); else sqlite3_bind_int(s,1,user);
  int rc=sqlite3_step(s);
  if(rc==SQLITE_ROW) { if(sqlite3_column_type(s,0)!=SQLITE_NULL) *up=sqlite3_column_int(s,0); if(sqlite3_column_type(s,1)!=SQLITE_NULL) *down=sqlite3_column_int(s,1); }
  sqlite3_finalize(s); if(rc!=SQLITE_ROW && rc!=SQLITE_DONE) return -1;
 }
 return 0;
}
const char *policy_name(int kind)
{
 switch(kind) { case POLICY_NONE:return "NONE"; case POLICY_WHITELIST:return "WHITELIST"; case POLICY_BLACKLIST:return "BLACKLIST"; case POLICY_EXPIRED:return "EXPIRED"; default:return "UNKNOWN"; }
}
struct json_object *policy_live(struct odac *c,int max_age)
{
 if(!RT(c)->live || RT(c)->now<RT(c)->live_at || RT(c)->now-RT(c)->live_at>=max_age) {
  struct json_object *a=odac_platform_devices(c);
  if(!a || !json_object_is_type(a,json_type_array)) { json_object_put(a); core_close_gate(c); return NULL; }
  json_object_put(RT(c)->live); RT(c)->live=a; RT(c)->live_at=RT(c)->now;
  policy_sync(c,a);
 }
 return RT(c)->live;
}
struct json_object *policy_live_find(struct odac *c,const char *mac)
{
 struct json_object *a=policy_live(c,ODAC_LIVE_SECONDS);
 if(!a) return NULL;
 for(size_t i=0;i<json_object_array_length(a);i++) { struct json_object *o=json_object_array_get_idx(a,i); if(!strcasecmp(core_str(o,"mac"),mac)) return o; }
 return NULL;
}
static int bound_admin(struct odac *c,const char *mac)
{
 sqlite3_stmt *s=db_prepare(c,"SELECT count(*) FROM device_bindings b JOIN users u ON u.id=b.user_id WHERE b.mac=? AND u.status='ACTIVE' AND (u.expires_at IS NULL OR u.expires_at>?) AND u.is_admin=1");
 int ok=0;
 if(s) {
  sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT);
  sqlite3_bind_int64(s,2,RT(c)->now);
  if(sqlite3_step(s)==SQLITE_ROW) ok=sqlite3_column_int(s,0)>0;
 }
 sqlite3_finalize(s);
 return ok;
}
int policy_enforce(struct odac *c,const char *mac)
{
 time_t expiry=0; int kind=policy_kind(c,mac,&expiry);
 struct core_session *s=session_by_mac(c,mac);
 if(kind<0) { core_close_gate(c); core_deauth(c,mac,1); return ENFORCE_AUTH_FAILED; }
 if(kind==POLICY_BLACKLIST || kind==POLICY_EXPIRED) return session_revoke_mac(c,mac)<0?ENFORCE_REVOKE_FAILED:ENFORCE_IDLE;
 /* With the portal disabled the controlled network is open: every device
  * that is not blacklisted is admitted without an account session. */
 if(!RT(c)->portal_enabled) {
  int open_up,open_down;
  if(policy_rates(c,mac,0,&open_up,&open_down)) { core_close_gate(c); return ENFORCE_AUTH_FAILED; }
  if(!grant_apply_soft(c,mac,c->config.session_seconds,open_up,open_down)) {
   if((s && session_valid(c,s) && s->is_admin) || bound_admin(c,mac))
    odac_platform_admin(c,mac,c->config.session_seconds);
   return ENFORCE_GRANTED;
  }
  return core_pending(c)?ENFORCE_REVOKE_FAILED:ENFORCE_AUTH_FAILED;
 }
 if(s) return session_apply(c,s);
 if(kind==POLICY_WHITELIST) {
  /* A valid whitelist entry grants access without any account session.
   * Rate precedence stays device over account over system default. */
  int up,down;
  if(policy_rates(c,mac,0,&up,&down)) { core_close_gate(c); return ENFORCE_AUTH_FAILED; }
  if(!grant_apply_soft(c,mac,c->config.session_seconds,up,down)) return ENFORCE_GRANTED;
  return core_pending(c)?ENFORCE_REVOKE_FAILED:ENFORCE_AUTH_FAILED;
 }
 return core_deauth(c,mac,1)<0?ENFORCE_REVOKE_FAILED:ENFORCE_IDLE;
}
void policy_expire(struct odac *c)
{
 for(int i=0;i<ODAC_GRANTS;i++) if(RT(c)->granted[i][0]) {
  char mac[18]; snprintf(mac,sizeof(mac),"%s",RT(c)->granted[i]); policy_enforce(c,mac);
 }
}
/* Admit newly observed live devices that already qualify without manual login
 * (whitelisted devices, returning session devices, or all non-blocked devices
 * when the portal is disabled), skipping already-granted MACs. */
void policy_admit_live(struct odac *c)
{
 if(!c->config.enabled || !RT(c)->online || core_pending(c)) return;
 struct json_object *live=policy_live(c,ODAC_LIVE_SECONDS);
 if(!live) return;
 int changed=0;
 for(size_t i=0;i<json_object_array_length(live);i++) {
  struct json_object *o=json_object_array_get_idx(live,i);
  char mac[18]; if(core_mac_normalize(core_str(o,"mac"),mac)) continue;
  if(grant_has(c,mac)) continue;
  time_t expiry=0; int kind=policy_kind(c,mac,&expiry);
  if(kind<0) { core_deauth(c,mac,1); continue; }
  if(kind==POLICY_BLACKLIST || kind==POLICY_EXPIRED) continue;
  if(!RT(c)->portal_enabled || kind==POLICY_WHITELIST || session_by_mac(c,mac)) {
   policy_enforce(c,mac);
   if(grant_has(c,mac)) changed=1;
  }
 }
 if(changed) RT(c)->live_at=0;
}
void policy_refresh(struct odac *c)
{
 session_expire(c);
 for(int i=0;i<ODAC_SESSIONS;i++) if(RT(c)->sessions[i].mac[0]) policy_enforce(c,RT(c)->sessions[i].mac);
 for(int i=0;i<ODAC_GRANTS;i++) if(RT(c)->granted[i][0] && !session_by_mac(c,RT(c)->granted[i])) {
  char mac[18]; snprintf(mac,sizeof(mac),"%s",RT(c)->granted[i]); policy_enforce(c,mac);
 }
 policy_admit_live(c);
}
/* With the portal disabled the controlled network is open: every device that
 * is not blacklisted is admitted without an account session. Blacklisted and
 * expired devices stay revoked, and a device that cannot be granted is left
 * out on its own instead of closing the gate for everyone else. */
void policy_apply_portal(struct odac *c)
{
 policy_refresh(c);
 if(RT(c)->portal_enabled) return;
 struct json_object *live=policy_live(c,ODAC_LIVE_SECONDS);
 if(!live) { core_close_gate(c); return; }
 for(size_t i=0;i<json_object_array_length(live);i++) {
  struct json_object *o=json_object_array_get_idx(live,i);
  char mac[18]; if(core_mac_normalize(core_str(o,"mac"),mac)) continue;
  time_t expiry=0; int kind=policy_kind(c,mac,&expiry);
  if(kind<0) { core_close_gate(c); continue; }
  if(kind==POLICY_BLACKLIST || kind==POLICY_EXPIRED) core_deauth(c,mac,1);
 }
}
void policy_prune_offline(struct odac *c)
{
 if(RT(c)->now<=ODAC_OFFLINE_EXPIRE_SECONDS) return;
 sqlite3_stmt *s=db_prepare(c,"DELETE FROM devices WHERE last_seen IS NOT NULL AND last_seen<?");
 if(s) {
  sqlite3_bind_int64(s,1,RT(c)->now-ODAC_OFFLINE_EXPIRE_SECONDS);
  if(sqlite3_step(s)!=SQLITE_DONE) core_close_gate(c);
 }
 sqlite3_finalize(s);
}
struct json_object *policy_devices(struct odac *c,struct json_object *p)
{
 int limit,offset;
 if(core_page(p,&limit,&offset)) return core_error("INVALID_INPUT","Invalid page");
 struct json_object *live=policy_live(c,ODAC_LIVE_SECONDS);
 if(!live) return core_error("PLATFORM","Client discovery unavailable");
 for(size_t i=0;i<json_object_array_length(live);i++) {
  struct json_object *item=json_object_array_get_idx(live,i);
  char mac[18]; if(!core_mac_normalize(core_str(item,"mac"),mac) && policy_record_live(c,mac,item,1)) return core_error("CAPACITY","Device record capacity reached");
 }
 policy_prune_offline(c);
 sqlite3_stmt *s=db_prepare(c,"SELECT d.mac,d.alias,d.first_seen,d.hostname,d.ipv4,d.ipv6,d.access_type,d.ssid,d.interface,d.last_seen,d.upload_bytes,d.download_bytes,COALESCE(p.policy,'NONE') AS policy,p.expires_at,p.upload_kbps,p.download_kbps,(SELECT u.username FROM device_bindings b JOIN users u ON u.id=b.user_id WHERE b.mac=d.mac ORDER BY b.created_at DESC,b.rowid DESC LIMIT 1) AS username FROM devices d LEFT JOIN device_policies p ON p.mac=d.mac ORDER BY COALESCE(d.last_seen,d.first_seen) DESC,d.mac LIMIT ? OFFSET ?");
 if(s) { sqlite3_bind_int(s,1,limit); sqlite3_bind_int(s,2,offset); }
 struct json_object *a=db_collect(s);
 if(!a) return core_error("DATABASE","Device query failed");
 for(size_t i=0;i<json_object_array_length(a);i++) {
  struct json_object *o=json_object_array_get_idx(a,i); const char *mac=core_str(o,"mac");
  struct json_object *current=policy_live_find(c,mac);
  if(current) {
   struct json_object *v=NULL;
   json_object_object_add(o,"online",json_object_object_get_ex(current,"online",&v) && v ? json_object_get(v) : NULL);
   json_object_object_add(o,"auth_state",json_object_object_get_ex(current,"auth_state",&v) && v ? json_object_get(v) : NULL);
   static const char *const lf[]={"hostname","ipv4","ipv6","access_type","ssid","interface","last_seen","upload_bytes","download_bytes",NULL};
   for(int k=0;lf[k];k++) {
    if(!json_object_object_get_ex(current,lf[k],&v) || !v) continue;
    if(json_object_is_type(v,json_type_string) && !core_str(current,lf[k])[0]) continue;
    json_object_object_add(o,lf[k],json_object_get(v));
   }
   if(core_bool(o,"online") && core_ll(o,"last_seen")<RT(c)->now) core_addint(o,"last_seen",RT(c)->now,1);
  } else {
   json_object_object_add(o,"online",json_object_new_boolean(0));
   json_object_object_add(o,"auth_state",NULL);
  }
  json_object_object_add(o,"granted",json_object_new_boolean(RT(c)->online && grant_has(c,mac)));
 }
 return core_list(a,db_scalar(c,"SELECT count(*) FROM devices",0));
}
struct json_object *policy_update(struct odac *c,struct json_object *p)
{
 const char *input=core_str(p,"mac"),*kind=core_str(p,"policy"); char mac[18];
 if(core_mac_normalize(input,mac)) return core_error("INVALID_INPUT","Invalid MAC address");
 for(int i=0;i<18;i++) mac[i]=(char)tolower((unsigned char)input[i]);
 if(core_has(p,"policy") && strcmp(kind,"NONE") && strcmp(kind,"WHITELIST") && strcmp(kind,"BLACKLIST")) return core_error("INVALID_INPUT","Invalid device policy");
 if((core_has(p,"alias") && (!json_object_is_type(json_object_object_get(p,"alias"),json_type_string) || !core_text(core_str(p,"alias"),128))) || (core_has(p,"expires_at") && !core_number(p,"expires_at",0,ODAC_TIME_MAX,1)) || (core_has(p,"upload_kbps") && !core_number(p,"upload_kbps",0,ODAC_RATE_MAX,1)) || (core_has(p,"download_kbps") && !core_number(p,"download_kbps",0,ODAC_RATE_MAX,1))) return core_error("INVALID_INPUT","Invalid device settings");
 if(policy_record(c,mac)) return core_error("CAPACITY","Device record capacity reached");
 struct json_object *exp_v=NULL; int has_exp=json_object_object_get_ex(p,"expires_at",&exp_v);
 int expired_now=has_exp && exp_v && json_object_get_int64(exp_v)<=RT(c)->now;
 if((core_has(p,"policy") && !strcmp(kind,"BLACKLIST")) || expired_now) {
  if(session_revoke_mac(c,mac)) return core_error("ENFORCEMENT_FAILED","Revocation failed; forwarding is closed");
 } else if(core_deauth(c,mac,1)) {
  return core_error("ENFORCEMENT_FAILED","Revocation failed; forwarding is closed");
 }
 if(db_exec(c,"BEGIN IMMEDIATE")) return core_error("DATABASE","Storage unavailable");
 sqlite3_stmt *s=db_prepare(c,"INSERT OR IGNORE INTO device_policies(mac) VALUES(?)"); int rc=SQLITE_ERROR;
 if(s) { sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT); rc=sqlite3_step(s); } sqlite3_finalize(s);
 if(rc==SQLITE_DONE) {
  s=db_prepare(c,"UPDATE device_policies SET policy=CASE WHEN ? THEN ? ELSE policy END,expires_at=CASE WHEN ? THEN ? ELSE expires_at END,upload_kbps=CASE WHEN ? THEN ? ELSE upload_kbps END,download_kbps=CASE WHEN ? THEN ? ELSE download_kbps END WHERE mac=?");
  if(s) {
   sqlite3_bind_int(s,1,core_has(p,"policy")); sqlite3_bind_text(s,2,kind,-1,SQLITE_TRANSIENT);
   const char *keys[]={"expires_at","upload_kbps","download_kbps"};
   for(int i=0;i<3;i++) { struct json_object *v=NULL; sqlite3_bind_int(s,3+i*2,json_object_object_get_ex(p,keys[i],&v)); if(v) sqlite3_bind_int64(s,4+i*2,json_object_get_int64(v)); else sqlite3_bind_null(s,4+i*2); }
   sqlite3_bind_text(s,9,mac,-1,SQLITE_TRANSIENT); rc=sqlite3_step(s);
  } else rc=SQLITE_ERROR; sqlite3_finalize(s);
 }
 if(rc==SQLITE_DONE && core_has(p,"alias")) {
  s=db_prepare(c,"UPDATE devices SET alias=? WHERE mac=?"); if(s) { sqlite3_bind_text(s,1,core_str(p,"alias"),-1,SQLITE_TRANSIENT); sqlite3_bind_text(s,2,mac,-1,SQLITE_TRANSIENT); rc=sqlite3_step(s); } else rc=SQLITE_ERROR; sqlite3_finalize(s);
 }
 if(rc!=SQLITE_DONE || db_exec(c,"COMMIT")) { db_exec(c,"ROLLBACK"); return core_error("DATABASE","Device change could not be saved"); }
 int was_online=RT(c)->online;
 int enforced=policy_enforce(c,mac); db_audit(c,"admin","device_update",mac,"");
 if(enforced==ENFORCE_REVOKE_FAILED || core_pending(c) || (was_online && !RT(c)->online))
  return core_error("ENFORCEMENT_FAILED","Policy saved; forwarding closed");
 if(enforced<0 && RT(c)->online && policy_live(c,0) && policy_live_find(c,mac))
  return core_error("ENFORCEMENT_FAILED","Policy saved; client authorization failed");
 return core_ok(json_object_new_object());
}
struct json_object *policy_disconnect(struct odac *c,struct json_object *p)
{
 char mac[18]; if(core_mac_normalize(core_str(p,"mac"),mac)) return core_error("INVALID_INPUT","Invalid MAC address");
 return core_enforced(session_revoke_mac(c,mac),json_object_new_object());
}
