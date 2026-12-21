package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const apiVersion = "0.1.0"
const maxBodyBytes = 1 << 20

type account struct {
	ID string `json:"id"`
	Email string `json:"email"`
	Salt string `json:"salt"`
	PasswordHash string `json:"password_hash"`
	CreatedAt time.Time `json:"created_at"`
}
type profile struct {
	ID string `json:"id"`
	OwnerID string `json:"-"`
	Name string `json:"name"`
	FilteringEnabled bool `json:"filtering_enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type diskState struct {
	Accounts map[string]account `json:"accounts"`
	Sessions map[string]string `json:"sessions"`
	Profiles map[string]profile `json:"profiles"`
}
type store struct { mu sync.RWMutex; path string; data diskState }
func newStore(path string) (*store,error) {
	s:=&store{path:path,data:diskState{Accounts:map[string]account{},Sessions:map[string]string{},Profiles:map[string]profile{},Devices:map[string]device{}}}
	b,err:=os.ReadFile(path)
	if err==nil { if err=json.Unmarshal(b,&s.data);err!=nil{return nil,err}; s.normalize(); return s,nil }
	if !errors.Is(err,os.ErrNotExist){return nil,err}
	if err=s.persistLocked();err!=nil{return nil,err}; return s,nil
}
func(s *store)normalize(){if s.data.Accounts==nil{s.data.Accounts=map[string]account{}};if s.data.Sessions==nil{s.data.Sessions=map[string]string{}};if s.data.Profiles==nil{s.data.Profiles=map[string]profile{}};if s.data.Devices==nil{s.data.Devices=map[string]device{}}}
func(s *store)persistLocked()error{
	if err:=os.MkdirAll(filepath.Dir(s.path),0700);err!=nil{return err}
	b,err:=json.MarshalIndent(s.data,"","  ");if err!=nil{return err}
	tmp:=s.path+".tmp";f,err:=os.OpenFile(tmp,os.O_WRONLY|os.O_CREATE|os.O_TRUNC,0600);if err!=nil{return err}
	if _,err=f.Write(b);err!=nil{_ = f.Close();return err};if err=f.Sync();err!=nil{_ = f.Close();return err};if err=f.Close();err!=nil{return err};return os.Rename(tmp,s.path)
}
func randomHex(n int)(string,error){b:=make([]byte,n);if _,err:=rand.Read(b);err!=nil{return "",err};return hex.EncodeToString(b),nil}
func pbkdf2SHA256(password,salt []byte,iterations int)[]byte{
	mac:=hmac.New(sha256.New,password);mac.Write(salt);mac.Write([]byte{0,0,0,1});u:=mac.Sum(nil);out:=append([]byte(nil),u...)
	for i:=1;i<iterations;i++{mac=hmac.New(sha256.New,password);mac.Write(u);u=mac.Sum(nil);for j:=range out{out[j]^=u[j]}}
	return out
}
func passwordDigest(password,salt string)string{raw,_:=hex.DecodeString(salt);return hex.EncodeToString(pbkdf2SHA256([]byte(password),raw,120000))}
type app struct{db *store}
func(a *app)routes()http.Handler{
	m:=http.NewServeMux()
	m.HandleFunc("GET /health",healthHandler)
	m.HandleFunc("POST /v1/auth/register",a.register)
	m.HandleFunc("POST /v1/auth/login",a.login)
	m.HandleFunc("POST /v1/auth/logout",a.auth(a.logout))
	m.HandleFunc("GET /v1/auth/me",a.auth(a.me))
	m.HandleFunc("GET /v1/profiles",a.auth(a.listProfiles))
	m.HandleFunc("POST /v1/profiles",a.auth(a.createProfile))
	m.HandleFunc("GET /v1/profiles/{id}",a.auth(a.getProfile))
	m.HandleFunc("PATCH /v1/profiles/{id}",a.auth(a.updateProfile))
	m.HandleFunc("DELETE /v1/profiles/{id}",a.auth(a.deleteProfile))\n m.HandleFunc("GET /v1/devices",a.auth(a.listDevices))\n m.HandleFunc("POST /v1/profiles/{id}/devices",a.auth(a.enrollDevice))\n m.HandleFunc("DELETE /v1/devices/{id}",a.auth(a.deleteDevice))\n m.HandleFunc("GET /v1/profiles/{id}/resolver-config",a.auth(a.resolverConfig))
	return securityHeaders(requestLogger(m))
}
type contextKey string
const userIDKey contextKey="userID"
func(a *app)auth(next http.HandlerFunc)http.HandlerFunc{return func(w http.ResponseWriter,r *http.Request){
	t:=strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"),"Bearer "))
	if t==""||t==r.Header.Get("Authorization"){writeError(w,401,"unauthorized","Bearer token required");return}
	a.db.mu.RLock();uid,ok:=a.db.data.Sessions[t];a.db.mu.RUnlock()
	if !ok{writeError(w,401,"unauthorized","Invalid or expired session");return}
	next(w,r.WithContext(withUser(r,uid)))
}}
func withUser(r *http.Request,id string)*http.Request{return r.WithContext(contextWithValue(r,id))}
func contextWithValue(r *http.Request,id string) interfaceContext {return interfaceContext{r,id}}
type interfaceContext struct{r *http.Request;id string}
func(c interfaceContext)Done() <-chan struct{}{return c.r.Context().Done()}
func(c interfaceContext)Err()error{return c.r.Context().Err()}
func(c interfaceContext)Deadline()(time.Time,bool){return c.r.Context().Deadline()}
func(c interfaceContext)Value(k any)any{if k==userIDKey{return c.id};return c.r.Context().Value(k)}
func currentUser(r *http.Request)string{return r.Context().Value(userIDKey).(string)}
type credentials struct{Email string `json:"email"`;Password string `json:"password"`}
func(a *app)register(w http.ResponseWriter,r *http.Request){
	var in credentials;if !decodeJSON(w,r,&in){return};in.Email=strings.ToLower(strings.TrimSpace(in.Email))
	if !validEmail(in.Email)||len(in.Password)<10||len(in.Password)>256{writeError(w,400,"invalid_input","Provide a valid email and a password between 10 and 256 characters");return}
	salt,err:=randomHex(16);if err!=nil{writeError(w,500,"internal","Could not create account");return};id,err:=randomHex(16);if err!=nil{writeError(w,500,"internal","Could not create account");return}
	a.db.mu.Lock();defer a.db.mu.Unlock()
	for _,u:=range a.db.data.Accounts{if u.Email==in.Email{writeError(w,409,"email_exists","An account with this email already exists");return}}
	u:=account{ID:id,Email:in.Email,Salt:salt,PasswordHash:passwordDigest(in.Password,salt),CreatedAt:time.Now().UTC()};a.db.data.Accounts[id]=u
	if err=a.db.persistLocked();err!=nil{delete(a.db.data.Accounts,id);writeError(w,500,"storage_error","Could not save account");return}
	writeJSON(w,201,map[string]any{"id":u.ID,"email":u.Email,"created_at":u.CreatedAt})
}
func(a *app)login(w http.ResponseWriter,r *http.Request){
	var in credentials;if !decodeJSON(w,r,&in){return};email:=strings.ToLower(strings.TrimSpace(in.Email))
	a.db.mu.Lock();defer a.db.mu.Unlock();var u account;found:=false
	for _,x:=range a.db.data.Accounts{if x.Email==email{u=x;found=true;break}}
	if !found||!hmac.Equal([]byte(passwordDigest(in.Password,u.Salt)),[]byte(u.PasswordHash)){writeError(w,401,"invalid_credentials","Email or password is incorrect");return}
	token,err:=randomHex(32);if err!=nil{writeError(w,500,"internal","Could not create session");return};a.db.data.Sessions[token]=u.ID
	if err=a.db.persistLocked();err!=nil{delete(a.db.data.Sessions,token);writeError(w,500,"storage_error","Could not save session");return}
	writeJSON(w,200,map[string]any{"access_token":token,"token_type":"Bearer","account":map[string]any{"id":u.ID,"email":u.Email}})
}
func(a *app)logout(w http.ResponseWriter,r *http.Request){token:=strings.TrimPrefix(r.Header.Get("Authorization"),"Bearer ");a.db.mu.Lock();delete(a.db.data.Sessions,token);err:=a.db.persistLocked();a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not revoke session");return};w.WriteHeader(204)}
func(a *app)me(w http.ResponseWriter,r *http.Request){a.db.mu.RLock();u,ok:=a.db.data.Accounts[currentUser(r)];a.db.mu.RUnlock();if !ok{writeError(w,404,"not_found","Account not found");return};writeJSON(w,200,map[string]any{"id":u.ID,"email":u.Email,"created_at":u.CreatedAt})}
type profileInput struct{Name string `json:"name"`;FilteringEnabled *bool `json:"filtering_enabled"`}
func(a *app)listProfiles(w http.ResponseWriter,r *http.Request){uid:=currentUser(r);a.db.mu.RLock();defer a.db.mu.RUnlock();items:=[]profile{};for _,p:=range a.db.data.Profiles{if p.OwnerID==uid{items=append(items,p)}};writeJSON(w,200,map[string]any{"profiles":items})}
func(a *app)createProfile(w http.ResponseWriter,r *http.Request){var in profileInput;if !decodeJSON(w,r,&in){return};in.Name=strings.TrimSpace(in.Name);if len(in.Name)<1||len(in.Name)>80{writeError(w,400,"invalid_input","Profile name must be 1–80 characters");return};enabled:=true;if in.FilteringEnabled!=nil{enabled=*in.FilteringEnabled};id,err:=randomHex(16);if err!=nil{writeError(w,500,"internal","Could not create profile");return};now:=time.Now().UTC();p:=profile{ID:id,OwnerID:currentUser(r),Name:in.Name,FilteringEnabled:enabled,CreatedAt:now,UpdatedAt:now};a.db.mu.Lock();a.db.data.Profiles[id]=p;err=a.db.persistLocked();if err!=nil{delete(a.db.data.Profiles,id)};a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not save profile");return};writeJSON(w,201,p)}
func(a *app)getProfile(w http.ResponseWriter,r *http.Request){p,ok:=a.ownedProfile(r);if !ok{writeError(w,404,"not_found","Profile not found");return};writeJSON(w,200,p)}
func(a *app)updateProfile(w http.ResponseWriter,r *http.Request){var in profileInput;if !decodeJSON(w,r,&in){return};a.db.mu.Lock();p,ok:=a.db.data.Profiles[r.PathValue("id")];if !ok||p.OwnerID!=currentUser(r){a.db.mu.Unlock();writeError(w,404,"not_found","Profile not found");return};if in.Name!=""{name:=strings.TrimSpace(in.Name);if len(name)<1||len(name)>80{a.db.mu.Unlock();writeError(w,400,"invalid_input","Profile name must be 1–80 characters");return};p.Name=name};if in.FilteringEnabled!=nil{p.FilteringEnabled=*in.FilteringEnabled};p.UpdatedAt=time.Now().UTC();a.db.data.Profiles[p.ID]=p;err:=a.db.persistLocked();a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not update profile");return};writeJSON(w,200,p)}
func(a *app)deleteProfile(w http.ResponseWriter,r *http.Request){a.db.mu.Lock();p,ok:=a.db.data.Profiles[r.PathValue("id")];if !ok||p.OwnerID!=currentUser(r){a.db.mu.Unlock();writeError(w,404,"not_found","Profile not found");return};delete(a.db.data.Profiles,p.ID);err:=a.db.persistLocked();a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not delete profile");return};w.WriteHeader(204)}
func(a *app)ownedProfile(r *http.Request)(profile,bool){a.db.mu.RLock();defer a.db.mu.RUnlock();p,ok:=a.db.data.Profiles[r.PathValue("id")];return p,ok&&p.OwnerID==currentUser(r)}
\ntype deviceInput struct{Name string `json:"name"`;Platform string `json:"platform"`}\nfunc(a *app)listDevices(w http.ResponseWriter,r *http.Request){uid:=currentUser(r);a.db.mu.RLock();defer a.db.mu.RUnlock();items:=[]device{};for _,d:=range a.db.data.Devices{if d.OwnerID==uid{items=append(items,d)}};writeJSON(w,200,map[string]any{"devices":items})}\nfunc(a *app)enrollDevice(w http.ResponseWriter,r *http.Request){var in deviceInput;if !decodeJSON(w,r,&in){return};in.Name=strings.TrimSpace(in.Name);in.Platform=strings.TrimSpace(in.Platform);if len(in.Name)<1||len(in.Name)>80||len(in.Platform)<1||len(in.Platform)>40{writeError(w,400,"invalid_input","Device name must be 1–80 characters and platform 1–40 characters");return};uid:=currentUser(r);pid:=r.PathValue("id");a.db.mu.Lock();p,ok:=a.db.data.Profiles[pid];if !ok||p.OwnerID!=uid{a.db.mu.Unlock();writeError(w,404,"not_found","Profile not found");return};id,err:=randomHex(16);if err!=nil{a.db.mu.Unlock();writeError(w,500,"internal","Could not enroll device");return};now:=time.Now().UTC();d:=device{ID:id,OwnerID:uid,ProfileID:pid,Name:in.Name,Platform:in.Platform,CreatedAt:now,LastSeenAt:now};a.db.data.Devices[id]=d;err=a.db.persistLocked();if err!=nil{delete(a.db.data.Devices,id)};a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not save device");return};writeJSON(w,201,d)}\nfunc(a *app)deleteDevice(w http.ResponseWriter,r *http.Request){uid:=currentUser(r);id:=r.PathValue("id");a.db.mu.Lock();d,ok:=a.db.data.Devices[id];if !ok||d.OwnerID!=uid{a.db.mu.Unlock();writeError(w,404,"not_found","Device not found");return};delete(a.db.data.Devices,id);err:=a.db.persistLocked();if err!=nil{a.db.data.Devices[id]=d};a.db.mu.Unlock();if err!=nil{writeError(w,500,"storage_error","Could not delete device");return};w.WriteHeader(204)}\nfunc(a *app)resolverConfig(w http.ResponseWriter,r *http.Request){p,ok:=a.ownedProfile(r);if !ok{writeError(w,404,"not_found","Profile not found");return};writeJSON(w,200,map[string]any{"profile_id":p.ID,"profile_name":p.Name,"filtering_enabled":p.FilteringEnabled,"resolver":{"protocols":[]string{"DoH","DoT"},"configuration_status":"pending_core_endpoint","note":"Resolver endpoints are supplied when NetworkAuthority-Core is deployed."},"generated_at":time.Now().UTC()})}\n\nfunc validEmail(s string)bool{at:=strings.IndexByte(s,'@');return at>0&&at<len(s)-3&&strings.Contains(s[at+1:],".")&&len(s)<=254}
func decodeJSON(w http.ResponseWriter,r *http.Request,v any)bool{r.Body=http.MaxBytesReader(w,r.Body,maxBodyBytes);d:=json.NewDecoder(r.Body);d.DisallowUnknownFields();if err:=d.Decode(v);err!=nil{writeError(w,400,"invalid_json","Request body must be valid JSON with known fields");return false};if err:=d.Decode(&struct{}{});err!=io.EOF{writeError(w,400,"invalid_json","Request body must contain a single JSON value");return false};return true}
func writeJSON(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json; charset=utf-8");w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)}
func writeError(w http.ResponseWriter,status int,code,message string){writeJSON(w,status,map[string]any{"error":map[string]string{"code":code,"message":message}})}
func healthHandler(w http.ResponseWriter,r *http.Request){writeJSON(w,200,map[string]string{"status":"ok","application":"NetworkAuthority API","version":apiVersion})}
func requestLogger(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){start:=time.Now();next.ServeHTTP(w,r);log.Printf("%s %s %s",r.Method,r.URL.Path,time.Since(start))})}
func securityHeaders(next http.Handler)http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("X-Content-Type-Options","nosniff");w.Header().Set("Cache-Control","no-store");w.Header().Set("Referrer-Policy","no-referrer");next.ServeHTTP(w,r)})}
func main(){addr:=os.Getenv("NETWORKAUTHORITY_API_ADDR");if addr==""{addr=":8080"};path:=os.Getenv("NETWORKAUTHORITY_API_DATA");if path==""{path="./data/networkauthority.json"};db,err:=newStore(path);if err!=nil{log.Fatalf("initialize store: %v",err)};srv:=&http.Server{Addr:addr,Handler:(&app{db:db}).routes(),ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,WriteTimeout:30*time.Second,IdleTimeout:60*time.Second};log.Printf("NetworkAuthority API v%s listening on %s",apiVersion,addr);if err=srv.ListenAndServe();err!=nil&&err!=http.ErrServerClosed{log.Fatal(err)}}
