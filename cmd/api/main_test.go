package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	db,err:=newStore(t.TempDir()+"/store.json");if err!=nil{t.Fatal(err)}
	return httptest.NewServer((&app{db:db}).routes())
}
func call(t *testing.T,client *http.Client,method,url,token,body string)(int,map[string]any){
	t.Helper();req,err:=http.NewRequest(method,url,strings.NewReader(body));if err!=nil{t.Fatal(err)}
	req.Header.Set("Content-Type","application/json");if token!=""{req.Header.Set("Authorization","Bearer "+token)}
	res,err:=client.Do(req);if err!=nil{t.Fatal(err)};defer res.Body.Close()
	var decoded map[string]any;if res.StatusCode!=204{if err=json.NewDecoder(res.Body).Decode(&decoded);err!=nil{t.Fatal(err)}}
	return res.StatusCode,decoded
}
func TestHealthHandler(t *testing.T){
	rec:=httptest.NewRecorder();healthHandler(rec,httptest.NewRequest(http.MethodGet,"/health",nil))
	if rec.Code!=200{t.Fatalf("status = %d, want 200",rec.Code)}
	var got map[string]string;if err:=json.Unmarshal(rec.Body.Bytes(),&got);err!=nil{t.Fatal(err)}
	if got["status"]!="ok"||got["application"]!="NetworkAuthority API"||got["version"]!=apiVersion{t.Fatalf("unexpected health response: %#v",got)}
}
func TestRegisterLoginProfileLifecycleAndIsolation(t *testing.T){
	s:=testServer(t);defer s.Close();client:=s.Client()
	status,body:=call(t,client,"POST",s.URL+"/v1/auth/register","","{\"email\":\"Test@Example.com\",\"password\":\"a-very-long-password\"}")
	if status!=201{t.Fatalf("register status=%d body=%v",status,body)}
	status,body=call(t,client,"POST",s.URL+"/v1/auth/register","","{\"email\":\"test@example.com\",\"password\":\"a-very-long-password\"}")
	if status!=409{t.Fatalf("duplicate register status=%d",status)}
	status,body=call(t,client,"POST",s.URL+"/v1/auth/login","","{\"email\":\"test@example.com\",\"password\":\"wrong-password-long\"}")
	if status!=401{t.Fatalf("bad login status=%d",status)}
	status,body=call(t,client,"POST",s.URL+"/v1/auth/login","","{\"email\":\"test@example.com\",\"password\":\"a-very-long-password\"}")
	if status!=200{t.Fatalf("login status=%d body=%v",status,body)}
	token:=body["access_token"].(string)
	status,_=call(t,client,"GET",s.URL+"/v1/auth/me",token,"")
	if status!=200{t.Fatalf("me status=%d",status)}
	status,body=call(t,client,"POST",s.URL+"/v1/profiles",token,"{\"name\":\"Family\",\"filtering_enabled\":true}")
	if status!=201{t.Fatalf("create profile status=%d body=%v",status,body)}
	pid:=body["id"].(string)
	status,body=call(t,client,"PATCH",s.URL+"/v1/profiles/"+pid,token,"{\"name\":\"Family Safe\",\"filtering_enabled\":false}")
	if status!=200||body["name"]!="Family Safe"||body["filtering_enabled"]!=false{t.Fatalf("update profile status=%d body=%v",status,body)}
	status,_=call(t,client,"GET",s.URL+"/v1/profiles/"+pid,"invalid-token","")
	if status!=401{t.Fatalf("unauth profile read status=%d",status)}
	status,_=call(t,client,"DELETE",s.URL+"/v1/profiles/"+pid,token,"")
	if status!=204{t.Fatalf("delete profile status=%d",status)}
	status,_=call(t,client,"GET",s.URL+"/v1/profiles/"+pid,token,"")
	if status!=404{t.Fatalf("deleted profile status=%d",status)}
	status,_=call(t,client,"POST",s.URL+"/v1/auth/logout",token,"")
	if status!=204{t.Fatalf("logout status=%d",status)}
	status,_=call(t,client,"GET",s.URL+"/v1/auth/me",token,"")
	if status!=401{t.Fatalf("after logout status=%d",status)}
}
func TestRegisterRejectsWeakPasswordAndUnknownFields(t *testing.T){
	s:=testServer(t);defer s.Close();client:=s.Client()
	status,_:=call(t,client,"POST",s.URL+"/v1/auth/register","","{\"email\":\"a@example.com\",\"password\":\"short\"}")
	if status!=400{t.Fatalf("weak password status=%d",status)}
	status,_=call(t,client,"POST",s.URL+"/v1/auth/register","","{\"email\":\"a@example.com\",\"password\":\"long-enough-password\",\"admin\":true}")
	if status!=400{t.Fatalf("unknown field status=%d",status)}
}
