#include "core.h"
#include <stdio.h>
#include <string.h>

int grant_has(struct odac *c,const char *mac)
{
 for(int i=0;i<ODAC_GRANTS;i++) if(!strcmp(RT(c)->granted[i],mac)) return 1;
 return 0;
}
int grant_count(struct odac *c)
{
 int n=0; for(int i=0;i<ODAC_GRANTS;i++) n+=!!RT(c)->granted[i][0]; return n;
}
int core_pending(struct odac *c)
{
 if(RT(c)->overflow) return 1;
 for(int i=0;i<ODAC_PENDING;i++) if(RT(c)->pending[i][0]) return 1;
 return 0;
}
int core_deauth(struct odac *c,const char *mac,int force)
{
 if(!force && !grant_has(c,mac)) return 0;
 if(odac_platform_deauth(c,mac)) {
  int slot=-1;
  for(int i=0;i<ODAC_PENDING;i++) {
   if(!strcmp(RT(c)->pending[i],mac)) { slot=i; break; }
   if(slot<0 && !RT(c)->pending[i][0]) slot=i;
  }
  if(slot>=0) snprintf(RT(c)->pending[slot],18,"%s",mac); else RT(c)->overflow=1;
  core_close_gate(c); return -1;
 }
 for(int i=0;i<ODAC_GRANTS;i++) if(!strcmp(RT(c)->granted[i],mac)) RT(c)->granted[i][0]=0;
 for(int i=0;i<ODAC_PENDING;i++) if(!strcmp(RT(c)->pending[i],mac)) RT(c)->pending[i][0]=0;
 return 0;
}
int grant_apply(struct odac *c,const char *mac,int seconds,int up,int down)
{
 if(!RT(c)->online || core_pending(c) || seconds<1) return -1;
 int slot=-1;
 for(int i=0;i<ODAC_GRANTS;i++) {
  if(!strcmp(RT(c)->granted[i],mac)) { slot=i; break; }
  if(slot<0 && !RT(c)->granted[i][0]) slot=i;
 }
 if(slot<0 || odac_platform_auth(c,mac,seconds,up,down)) { core_close_gate(c); core_deauth(c,mac,1); return -1; }
 snprintf(RT(c)->granted[slot],18,"%s",mac); return 0;
}
/* Open mode admits every device that is not blacklisted. A device that cannot
 * be granted is left out on its own; the gate stays open for the others. */
int grant_apply_soft(struct odac *c,const char *mac,int seconds,int up,int down)
{
 if(!RT(c)->online || core_pending(c) || seconds<1) return -1;
 int slot=-1;
 for(int i=0;i<ODAC_GRANTS;i++) {
  if(!strcmp(RT(c)->granted[i],mac)) { slot=i; break; }
  if(slot<0 && !RT(c)->granted[i][0]) slot=i;
 }
 if(slot<0) return -1;
 if(odac_platform_auth(c,mac,seconds,up,down)) { core_deauth(c,mac,1); return -1; }
 snprintf(RT(c)->granted[slot],18,"%s",mac); return 0;
}
void session_retry(struct odac *c)
{
 for(int i=0;i<ODAC_PENDING;i++) if(RT(c)->pending[i][0]) {
  char mac[18]; snprintf(mac,sizeof(mac),"%s",RT(c)->pending[i]); core_deauth(c,mac,1);
 }
}
struct core_session *session_by_mac(struct odac *c,const char *mac)
{
 for(int i=0;i<ODAC_SESSIONS;i++) if(RT(c)->sessions[i].mac[0] && !strcmp(RT(c)->sessions[i].mac,mac)) return &RT(c)->sessions[i];
 return NULL;
}
struct core_session *session_find(struct odac *c,const char *token,const char *mac)
{
 struct core_session *s=session_by_mac(c,mac);
 return s && core_hex64(token) && core_equal(s->token,token) && session_valid(c,s)?s:NULL;
}
void session_drop(struct core_session *s) { explicit_bzero(s,sizeof(*s)); }
void session_delete_db(struct odac *c,const char *mac)
{
 if(!c->db || !mac || !mac[0]) return;
 sqlite3_stmt *q=db_prepare(c,"DELETE FROM sessions WHERE mac=?");
 if(q) { sqlite3_bind_text(q,1,mac,-1,SQLITE_TRANSIENT); if(sqlite3_step(q)!=SQLITE_DONE) core_close_gate(c); }
 sqlite3_finalize(q);
}
static void session_delete_user_db(struct odac *c,int user)
{
 if(!c->db) return;
 if(!user) { db_exec(c,"DELETE FROM sessions"); return; }
 sqlite3_stmt *q=db_prepare(c,"DELETE FROM sessions WHERE user_id=?");
 if(q) { sqlite3_bind_int(q,1,user); if(sqlite3_step(q)!=SQLITE_DONE) core_close_gate(c); }
 sqlite3_finalize(q);
}
static void binding_delete_db(struct odac *c,const char *mac,int user)
{
 if(!c->db || !mac || !mac[0] || !user) return;
 sqlite3_stmt *q=db_prepare(c,"DELETE FROM device_bindings WHERE mac=? AND user_id=?");
 if(q) { sqlite3_bind_text(q,1,mac,-1,SQLITE_TRANSIENT); sqlite3_bind_int(q,2,user); if(sqlite3_step(q)!=SQLITE_DONE) core_close_gate(c); }
 sqlite3_finalize(q);
}
static struct core_session *session_oldest(struct odac *c,int user,const char *exclude_mac)
{
 struct core_session *best=NULL;
 for(int i=0;i<ODAC_SESSIONS;i++) {
  struct core_session *s=&RT(c)->sessions[i];
  if(!s->mac[0] || (user && s->user_id!=user) || (exclude_mac && !strcmp(s->mac,exclude_mac))) continue;
  if(!best || s->created_at<best->created_at || (s->created_at==best->created_at && s->seq<best->seq)) best=s;
 }
 return best;
}
static int session_evict_one(struct odac *c,struct core_session *s,const char *reason,int drop_binding)
{
 if(!s || !s->mac[0]) return 0;
 char mac[18]; snprintf(mac,sizeof(mac),"%s",s->mac);
 int user=s->user_id;
 if(core_deauth(c,mac,1)) return -1;
 session_delete_db(c,mac);
 if(drop_binding) binding_delete_db(c,mac,user);
 db_audit(c,"system","evict",mac,reason?reason:"");
 session_drop(s);
 return 0;
}
int session_count(struct odac *c,int user)
{
 int n=0;
 for(int i=0;i<ODAC_SESSIONS;i++) if(RT(c)->sessions[i].mac[0] && (!user || RT(c)->sessions[i].user_id==user)) n++;
 return n;
}
int session_valid(struct odac *c,struct core_session *s)
{
 if(!s || !s->mac[0] || s->expires<=RT(c)->now) return 0;
 time_t expires=0; int kind=policy_kind(c,s->mac,&expires);
 if(kind<0 || kind==POLICY_BLACKLIST || kind==POLICY_EXPIRED) return 0;
 sqlite3_stmt *q=db_prepare(c,"SELECT status,expires_at,is_admin FROM users WHERE id=?"); int valid=0;
 if(q) {
  sqlite3_bind_int(q,1,s->user_id);
  int rc=sqlite3_step(q);
  if(rc!=SQLITE_ROW && rc!=SQLITE_DONE) core_close_gate(c);
  if(rc==SQLITE_ROW) {
   valid=!strcmp((const char *)sqlite3_column_text(q,0),"ACTIVE") && (sqlite3_column_type(q,1)==SQLITE_NULL || sqlite3_column_int64(q,1)>RT(c)->now);
   s->is_admin=valid && sqlite3_column_int(q,2)==1;
  }
 } else core_close_gate(c);
 sqlite3_finalize(q); return valid;
}
void session_touch(struct odac *c,struct core_session *s)
{
 if(!c->db || !s || !s->mac[0] || !session_valid(c,s)) return;
 time_t next=RT(c)->now+c->config.session_seconds;
 sqlite3_stmt *uq=db_prepare(c,"SELECT expires_at FROM users WHERE id=?");
 if(uq) {
  sqlite3_bind_int(uq,1,s->user_id);
  if(sqlite3_step(uq)==SQLITE_ROW && sqlite3_column_type(uq,0)!=SQLITE_NULL) {
   time_t ue=(time_t)sqlite3_column_int64(uq,0);
   if(ue<next) next=ue;
  }
 }
 sqlite3_finalize(uq);
 s->last_seen=RT(c)->now;
 if(next>s->expires) s->expires=next;
 if(!s->synced_at || RT(c)->now<s->synced_at || RT(c)->now-s->synced_at>=ODAC_SESSION_SYNC_SECONDS) {
  sqlite3_stmt *q=db_prepare(c,"UPDATE sessions SET last_seen=?,expires_at=? WHERE token=?");
  if(q) {
   sqlite3_bind_int64(q,1,s->last_seen); sqlite3_bind_int64(q,2,s->expires);
   sqlite3_bind_text(q,3,s->token,-1,SQLITE_TRANSIENT);
   if(sqlite3_step(q)==SQLITE_DONE) s->synced_at=RT(c)->now;
   else core_close_gate(c);
  }
  sqlite3_finalize(q);
 }
}
void session_flush(struct odac *c)
{
 if(!c || !c->db || !c->runtime) return;
 if(sqlite3_exec(c->db,"BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK) return;
 sqlite3_stmt *q=NULL;
 if(sqlite3_prepare_v2(c->db,"UPDATE sessions SET last_seen=?,expires_at=? WHERE token=?",-1,&q,NULL)==SQLITE_OK) {
  for(int i=0;i<ODAC_SESSIONS;i++) {
   struct core_session *s=&RT(c)->sessions[i];
   if(!s->mac[0] || s->synced_at==s->last_seen) continue;
   sqlite3_bind_int64(q,1,s->last_seen); sqlite3_bind_int64(q,2,s->expires);
   sqlite3_bind_text(q,3,s->token,-1,SQLITE_TRANSIENT);
   sqlite3_step(q); sqlite3_reset(q); sqlite3_clear_bindings(q);
   s->synced_at=s->last_seen;
  }
  sqlite3_finalize(q);
 }
 sqlite3_exec(c->db,"COMMIT",NULL,NULL,NULL);
}
int session_restore(struct odac *c)
{
 if(!c || !c->db || !c->runtime) return -1;
 sqlite3_stmt *del=db_prepare(c,"DELETE FROM sessions WHERE expires_at<=? OR user_id NOT IN (SELECT id FROM users WHERE status='ACTIVE' AND (expires_at IS NULL OR expires_at>?))");
 if(!del) return -1;
 sqlite3_bind_int64(del,1,RT(c)->now); sqlite3_bind_int64(del,2,RT(c)->now);
 int drc=sqlite3_step(del); sqlite3_finalize(del);
 if(drc!=SQLITE_DONE) return -1;
 long long total=db_scalar(c,"SELECT count(*) FROM sessions",0);
 if(total<0) return -1;
 sqlite3_stmt *q=db_prepare(c,"SELECT s.token,s.mac,s.user_id,u.is_admin,s.created_at,s.last_seen,s.expires_at,u.max_devices,u.expires_at FROM sessions s JOIN users u ON u.id=s.user_id ORDER BY s.created_at DESC,s.rowid DESC");
 if(!q) return -1;
 int slot=0, rc; uint64_t seq=(uint64_t)total+1;
 while((rc=sqlite3_step(q))==SQLITE_ROW) {
  const char *tok=(const char *)sqlite3_column_text(q,0), *rawmac=(const char *)sqlite3_column_text(q,1);
  char mac[18]; int user=sqlite3_column_int(q,2), adm=sqlite3_column_int(q,3)==1;
  time_t cat=(time_t)sqlite3_column_int64(q,4), seen=(time_t)sqlite3_column_int64(q,5), exp=(time_t)sqlite3_column_int64(q,6);
  int umax=sqlite3_column_int(q,7);
  if(sqlite3_column_type(q,8)!=SQLITE_NULL) { time_t uexp=(time_t)sqlite3_column_int64(q,8); if(uexp<exp) exp=uexp; }
  time_t pexp=0; int kind=core_mac_normalize(rawmac,mac)?-1:policy_kind(c,mac,&pexp);
  if(!core_hex64(tok) || kind<0 || kind==POLICY_BLACKLIST || kind==POLICY_EXPIRED || exp<=RT(c)->now ||
     slot>=c->config.max_sessions || slot>=ODAC_SESSIONS || session_count(c,user)>=umax) {
   if(rawmac) session_delete_db(c,rawmac);
   continue;
  }
  struct core_session *s=&RT(c)->sessions[slot++];
  snprintf(s->token,sizeof(s->token),"%s",tok); snprintf(s->mac,sizeof(s->mac),"%s",mac);
  s->user_id=user; s->is_admin=adm; s->created_at=cat; s->last_seen=seen; s->synced_at=seen; s->expires=exp;
  s->seq=seq>1?--seq:1;
 }
 sqlite3_finalize(q);
 if(rc!=SQLITE_DONE) return -1;
 RT(c)->next_seq=(uint64_t)total+1;
 return 0;
}
int session_apply(struct odac *c,struct core_session *s)
{
 int up,down;
 if(!session_valid(c,s)) { s->authorized=0; session_delete_db(c,s->mac); return core_deauth(c,s->mac,1)<0?ENFORCE_REVOKE_FAILED:ENFORCE_IDLE; }
 int rem=(int)(s->expires-RT(c)->now);
 if(!RT(c)->online) {
  s->authorized=0;
  if(s->is_admin) {
   if(odac_platform_admin(c,s->mac,rem)) return ENFORCE_AUTH_FAILED;
   return ENFORCE_IDLE;
  }
  return core_deauth(c,s->mac,0)<0?ENFORCE_REVOKE_FAILED:ENFORCE_IDLE;
 }
 if(policy_rates(c,s->mac,s->user_id,&up,&down)) { core_close_gate(c); return ENFORCE_AUTH_FAILED; }
 int rc=grant_apply_soft(c,s->mac,rem,up,down);
 if(!rc && s->is_admin && odac_platform_admin(c,s->mac,rem)) { core_deauth(c,s->mac,1); rc=-1; }
 s->authorized=(rc==0);
 if(s->authorized) { session_touch(c,s); return ENFORCE_GRANTED; }
 return core_pending(c)?ENFORCE_REVOKE_FAILED:ENFORCE_AUTH_FAILED;
}
static int session_deauth_ram(struct odac *c,int user)
{
 int rc=0;
 for(int i=0;i<ODAC_SESSIONS;i++) {
  struct core_session *s=&RT(c)->sessions[i];
  if(!s->mac[0] || (user && s->user_id!=user)) continue;
  if(core_deauth(c,s->mac,1)) rc=-1;
  session_drop(s);
 }
 return rc;
}
int session_suspend_all(struct odac *c)
{
 session_flush(c);
 int rc=session_deauth_ram(c,0);
 for(int i=0;i<ODAC_GRANTS;i++) if(RT(c)->granted[i][0]) {
  char mac[18]; snprintf(mac,sizeof(mac),"%s",RT(c)->granted[i]); if(core_deauth(c,mac,1)) rc=-1;
 }
 return rc;
}
int session_revoke_mac(struct odac *c,const char *mac)
{
 struct core_session *s=session_by_mac(c,mac);
 session_delete_db(c,mac);
 if(s) session_drop(s);
 return core_deauth(c,mac,1);
}
int session_revoke_user(struct odac *c,int user)
{
 session_delete_user_db(c,user);
 return session_deauth_ram(c,user);
}
int session_revoke_all(struct odac *c)
{
 int rc=session_revoke_user(c,0);
 for(int i=0;i<ODAC_GRANTS;i++) if(RT(c)->granted[i][0]) {
  char mac[18]; snprintf(mac,sizeof(mac),"%s",RT(c)->granted[i]); if(core_deauth(c,mac,1)) rc=-1;
 }
 return rc;
}
int session_reconcile(struct odac *c,int user,int maximum)
{
 int rc=0;
 while(session_count(c,user)>maximum) {
  struct core_session *s=session_oldest(c,user,NULL);
  if(!s) break;
  if(session_evict_one(c,s,user?"device limit":"session limit",user!=0)) { rc=-1; break; }
 }
 return rc;
}
void session_expire(struct odac *c)
{
 for(int i=0;i<ODAC_SESSIONS;i++) {
  struct core_session *s=&RT(c)->sessions[i];
  if(s->mac[0] && !session_valid(c,s)) { session_delete_db(c,s->mac); core_deauth(c,s->mac,1); session_drop(s); }
 }
}
struct json_object *session_create(struct odac *c,int user,int maximum,time_t expires,const char *mac)
{
 struct core_session *old=session_by_mac(c,mac), *s=NULL;
 int own=old && old->user_id==user;
 while(session_count(c,user)-own>=maximum) {
  struct core_session *victim=session_oldest(c,user,mac);
  if(!victim) return core_error("SESSION_LIMIT","Session capacity reached");
  if(session_evict_one(c,victim,"device limit",1)) return core_error("ENFORCEMENT_PENDING","Revocation failed");
 }
 while(session_count(c,0)-(old!=NULL)>=c->config.max_sessions) {
  struct core_session *victim=session_oldest(c,0,mac);
  if(!victim) return core_error("SESSION_LIMIT","Session capacity reached");
  if(session_evict_one(c,victim,"session limit",0)) return core_error("ENFORCEMENT_PENDING","Revocation failed");
 }
 if(old) { if(core_deauth(c,mac,1)) return core_error("ENFORCEMENT_PENDING","Revocation failed"); session_delete_db(c,mac); session_drop(old); s=old; }
 for(int i=0;!s && i<ODAC_SESSIONS;i++) if(!RT(c)->sessions[i].mac[0]) s=&RT(c)->sessions[i];
 if(!s) return core_error("SESSION_LIMIT","Session capacity reached");
 if(core_random(s->token)) return core_error("CRYPTO_FAILED","Randomness unavailable");
 snprintf(s->mac,sizeof(s->mac),"%s",mac); s->user_id=user;
 s->created_at=RT(c)->now; s->last_seen=RT(c)->now; s->synced_at=RT(c)->now; s->seq=++RT(c)->next_seq;
 s->expires=RT(c)->now+c->config.session_seconds;
 if(expires && expires<s->expires) s->expires=expires;
 if(session_apply(c,s)<0) { core_deauth(c,mac,1); session_drop(s); return core_error("ENFORCEMENT_FAILED","Authorization failed"); }
 sqlite3_stmt *q=db_prepare(c,"INSERT OR REPLACE INTO sessions(token,mac,user_id,created_at,last_seen,expires_at) VALUES(?,?,?,?,?,?)");
 int saved=0;
 if(q) {
  sqlite3_bind_text(q,1,s->token,-1,SQLITE_TRANSIENT); sqlite3_bind_text(q,2,s->mac,-1,SQLITE_TRANSIENT);
  sqlite3_bind_int(q,3,s->user_id); sqlite3_bind_int64(q,4,s->created_at);
  sqlite3_bind_int64(q,5,s->last_seen); sqlite3_bind_int64(q,6,s->expires);
  saved=sqlite3_step(q)==SQLITE_DONE;
 }
 sqlite3_finalize(q);
 if(!saved) { core_deauth(c,mac,1); session_drop(s); core_close_gate(c); return core_error("DATABASE","Session could not be stored"); }
 struct json_object *o=json_object_new_object();
 core_addstr(o,"token",s->token); core_addint(o,"expires_at",s->expires,1);
 core_addint(o,"expires_in",(long long)(s->expires-RT(c)->now),1);
 json_object_object_add(o,"is_admin",json_object_new_boolean(s->is_admin));
 return core_ok(o);
}
