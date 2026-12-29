using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using System.Security.Principal;
using Microsoft.Win32;
using System.Web.Script.Serialization;
using System.Reflection;

namespace BTester {
 public sealed class Finding {
    public string id {get;set;}
    public string level {get;set;}
    public string detail {get;set;}
 }
 public sealed class Engine {
    readonly Dictionary<string,Finding> results=new Dictionary<string,Finding>();
    readonly Action<int,string> progress;
    internal static string Text(string name) {
        using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream(name))) return r.ReadToEnd();
    }
    internal static readonly JavaScriptSerializer Json=new JavaScriptSerializer();
    internal static readonly string[] Ids=Json.Deserialize<Dictionary<string,string[]>>(Text("catalog.json")).Keys.ToArray();
    public Engine(Action<int,string> onStage) {progress=onStage;}
    void Record(string id,string level,string detail) { results[id]=new Finding{id=id,level=level,detail=detail}; }
    void Flag(string id,object value,bool expected=true,bool important=false) {
        if(value==null)return;
        var b=Convert.ToBoolean(value);
        Record(id,b==expected?"pass":important?"high":"review", b?"Etkin":"Kapalı");
    }
    void Age(string id,object date,int threshold) {
        if(date==null)return;
        var d=Convert.ToDateTime(date);
        if(d.Year<2000)return;
        int days=(int)Math.Floor((DateTime.Now-d.ToLocalTime()).TotalDays);
        Record(id,days<0?"unknown":days>=threshold?"review":"info", days<0?"Gelecekte bir tarih bildirildi.":days+" gün önce. İnceleme eşiği "+threshold+" gün.");
    }
    static int? Reg(string key,string name) {
        object v=Registry.GetValue(@"HKEY_LOCAL_MACHINE\"+key,name,null);
        if(v==null || !(v is int))return null;
        return (int)v;
    }
    void Setting(string id,string key,string name,int good,bool important=false) {
        Safely(delegate{
            int? v=Reg(key,name);
            if(v==null){Record(id,"info","Açık ilke değeri yok. Windows varsayılanını ve merkezi yönetimi kontrol edin.");return;}
            Record(id,v==good?"pass":(v!=0&&v!=1)?"unknown":important?"high":"review",name+" = "+v);
        });
    }
    // All scopes are local. Data access failures leave the relevant row unknown.
    static void Safely(Action run){try{run();}catch(Exception ex){Trace.WriteLine(ex.GetType().Name);}}
    static void Query(string ns,string sql,Action<ManagementObject> read) {
        var opts=new EnumerationOptions{Timeout=TimeSpan.FromSeconds(20),ReturnImmediately=true};
        using(var se=new ManagementObjectSearcher(new ManagementScope(ns),new ObjectQuery(sql),opts))
        using(var rows=se.Get())foreach(ManagementObject o in rows)using(o)read(o);
    }
    static bool Has(object values,int code) {
        var array=values as Array;
        return array!=null && array.Cast<object>().Any(x=>Convert.ToInt32(x)==code);
    }
    void Stage(int n,string name,Action action) { progress(n,name);Safely(action); }
    public Finding[] Run(){
        results.Clear();
        Stage(1,"Windows ve güncellemeler",Updates);
        Stage(2,"Donanım ve veri koruması",Device);
        Stage(3,"Uç nokta koruması",Defender);
        Stage(4,"Windows güvenlik duvarı",Firewall);
        Stage(5,"Oturum ve protokoller",Policies);
        Stage(6,"Yerel gruplar ve haklar",Accounts);
        Stage(7,"Grup İlkesi sonuçları",GroupPolicy);
        Stage(8,"Güvenlik günlükleri",Events);
        return Ids.Select(k=>results.ContainsKey(k)?results[k]:new Finding{id=k,level="unknown",detail="Veri alınamadı. Bu sürümde özellik, sağlayıcı veya erişim olmayabilir."}).ToArray();
    }
    const string Local=@"root\cimv2", Control=@"SYSTEM\CurrentControlSet\Control\", Pol=@"SOFTWARE\Policies\Microsoft\Windows\";
    bool dc=false,roleKnown=false;
    void Updates() {
        Safely(()=>Query(Local,"SELECT ProductType,LastBootUpTime,Version FROM Win32_OperatingSystem",o=>{
            dc=Convert.ToInt32(o["ProductType"])==2;roleKnown=true;
            Record("os","info","Windows "+o["Version"]+" · "+(dc?"Etki alanı denetleyicisi":Convert.ToInt32(o["ProductType"])==1?"İstemci":"Sunucu"));
            DateTime t=ManagementDateTimeConverter.ToDateTime((string)o["LastBootUpTime"]);
            Record("uptime","info","Son açılıştan beri "+(int)(DateTime.Now-t).TotalDays+" gün.");
        }));
        Safely(()=>Query(Local,"SELECT PartOfDomain FROM Win32_ComputerSystem",o=>Record("domain","info",Convert.ToBoolean(o["PartOfDomain"])?"AD etki alanı üyesi.":"Klasik AD üyeliği yok.")));
        Safely(delegate{
            dynamic u=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.AutoUpdate"));
            object d=u.Results.LastSearchSuccessDate;Age("search",d,7);
            d=u.Results.LastInstallationSuccessDate;Age("install",d,35);
        });
        Safely(delegate{
            dynamic u=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.SystemInfo"));
            bool reboot=u.RebootRequired;
            Record("reboot",reboot?"review":"info",reboot?"Windows Update yeniden başlatma bekliyor.":"Windows Update isteği görünmüyor.");
        });
        Setting("au",Pol+@"WindowsUpdate\AU","NoAutoUpdate",0);
        Safely(delegate{
            string url=Registry.GetValue(@"HKEY_LOCAL_MACHINE\"+Pol+"WindowsUpdate","WUServer",null) as string;
            Record("wsus",url!=null&&url.StartsWith("http:",StringComparison.OrdinalIgnoreCase)?"review":"info",String.IsNullOrEmpty(url)?"WSUS adresi tanımlı değil.":url.StartsWith("https:",StringComparison.OrdinalIgnoreCase)?"HTTPS adresi tanımlı.":"HTTPS dışı yapılandırma.");
        });
    }
    void Device(){
        Safely(delegate{
            int? enabled=Reg(Control+"SecureBoot\\State","UEFISecureBootEnabled");
            if(enabled.HasValue)Flag("boot",enabled.Value);
        });
        Safely(()=>Query(@"root\CIMV2\Security\MicrosoftTpm","SELECT IsEnabled_InitialValue FROM Win32_Tpm",o=>Flag("tpm",o["IsEnabled_InitialValue"])));
        Safely(()=>Query(@"root\CIMV2\Security\MicrosoftVolumeEncryption","SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume",o=>{
            if(!String.Equals((string)o["DriveLetter"],Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))return;
            if(o["ProtectionStatus"]!=null&&Convert.ToInt32(o["ProtectionStatus"])<2)Flag("bitlocker",o["ProtectionStatus"]);
        }));
        Safely(()=>Query(@"root\Microsoft\Windows\DeviceGuard","SELECT * FROM Win32_DeviceGuard",o=>{
            if(o["VirtualizationBasedSecurityStatus"]!=null)Flag("vbs",Convert.ToInt32(o["VirtualizationBasedSecurityStatus"])==2);
            if(o["SecurityServicesRunning"]!=null){
                Flag("guard",Has(o["SecurityServicesRunning"],1));Flag("memory",Has(o["SecurityServicesRunning"],2));
            }
            if(o["UsermodeCodeIntegrityPolicyEnforcementStatus"]!=null){
                int mode=Convert.ToInt32(o["UsermodeCodeIntegrityPolicyEnforcementStatus"]);
                Record("appctrl","info",mode==2?"Zorlama modu":mode==1?"Denetim modu":"Kapalı veya diğer mod");
            }
        }));
    }
    void Defender(){
        bool primary=false;
        Safely(()=>Query(@"root\Microsoft\Windows\Defender","SELECT * FROM MSFT_MpComputerStatus",o=>{
            var mode=o.Properties.Cast<PropertyData>().FirstOrDefault(x=>x.Name=="AMRunningMode");
            if(mode==null||mode.Value==null)return;
            primary=String.Equals(mode.Value.ToString(),"Normal",StringComparison.OrdinalIgnoreCase);
            Record("av",primary?"info":"review",primary?"Defender normal modda.":"Pasif veya farklı mod. Birincil ürünü doğrulayın.");
            if(!primary)return;
            foreach(var pair in new[]{"realtime:RealTimeProtectionEnabled","behavior:BehaviorMonitorEnabled","ioav:IoavProtectionEnabled","tamper:IsTamperProtected","access:OnAccessProtectionEnabled","engine:AMServiceEnabled"}){
                var a=pair.Split(':'); Safely(()=>Flag(a[0],o[a[1]],true,a[0]=="realtime"||a[0]=="engine"));
            }
            Safely(()=>Age("signatures",ManagementDateTimeConverter.ToDateTime((string)o["AntivirusSignatureLastUpdated"]),3));
            Safely(()=>Age("quick",ManagementDateTimeConverter.ToDateTime((string)o["QuickScanEndTime"]),14));
        }));
        if(!primary)return;
        Safely(()=>Query(@"root\Microsoft\Windows\Defender","SELECT PUAProtection,EnableNetworkProtection,EnableControlledFolderAccess FROM MSFT_MpPreference",o=>{
            foreach(var pair in new[]{"pua:PUAProtection","network:EnableNetworkProtection","folders:EnableControlledFolderAccess"}){
                var a=pair.Split(':');if(o[a[1]]==null)continue;
                var n=Convert.ToInt32(o[a[1]]);Record(a[0],n==1?"pass":"review",n==1?"Engelleme":n==2?"Denetim":n==0?"Kapalı":"Diğer mod");
            }
        }));
    }
    void Firewall(){
        dynamic fw=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
        foreach(int p in new[]{1,2,4}){
            string k=p==1?"domainfw":p==2?"privatefw":"publicfw";
            Safely(delegate{
                bool enabled=fw.FirewallEnabled[p];int inbound=(int)fw.DefaultInboundAction[p];
                Record(k,enabled&&inbound==0?"pass":"high",(enabled?"Açık":"Kapalı")+" · Varsayılan gelen trafik "+(inbound==0?"engelleniyor.":"izinli."));
            });
        }
        int count=0,rdp=0,smb=0,wide=0,skip=0;
        foreach(dynamic r in fw.Rules) {
            try {
                if(!r.Enabled||(int)r.Direction!=1||(int)r.Action!=1)continue;
                count++;
                if((int)r.Protocol!=6&&(int)r.Protocol!=17)continue;
                string scope=r.RemoteAddresses;
                if(scope!="*"&&scope!="0.0.0.0/0"&&scope!="::/0")continue;
                string ports=r.LocalPorts;
                if(String.IsNullOrEmpty(ports)||ports=="*")continue;
                bool hasRdp=false,hasSmb=false,isWide=false;
                foreach(var port in ports.Split(',')){
                    var parts=port.Split('-');int lo,hi;
                    if(!Int32.TryParse(parts[0],out lo)||!Int32.TryParse(parts.Last(),out hi))continue;
                    hasRdp|=lo<=3389&&hi>=3389;hasSmb|=lo<=445&&hi>=445;isWide|=hi-lo>=1023;
                }
                if(hasRdp)rdp++;if(hasSmb)smb++;if(isWide)wide++;
            }catch{skip++;}
        }
        Record("rules",skip>0?"unknown":"info",count+" etkin gelen izin. Eksik okunan "+skip+".");
        Scope("rdprule",rdp,skip);Scope("smbrule",smb,skip);Scope("widerule",wide,skip);
    }
    void Scope(string id,int n,int missed) {
        Record(id,n>0?"review":missed>0?"unknown":"info","Geniş kaynaklı eşleşen kural sayısı "+n+".");
    }
    void Policies(){
        string u=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        Setting("uac",u,"EnableLUA",1,true);Setting("desktop",u,"PromptOnSecureDesktop",1);
        Safely(delegate{
            int? t=Reg(u,"InactivityTimeoutSecs");
            if(t.HasValue)Record("idle",t==0||t>900?"review":"info",t+" saniye. Sıfır, bu ilkenin süre sınırı koymadığını belirtir.");
        });
        Setting("anonymous",Control+"Lsa","EveryoneIncludesAnonymous",0);Setting("blank",Control+"Lsa","LimitBlankPasswordUse",1);
        Setting("llmnr",Pol+"DNSClient","EnableMulticast",0);
        Setting("pslog",Pol+@"PowerShell\ScriptBlockLogging","EnableScriptBlockLogging",1);
        Safely(delegate{
            int? lm=Reg(Control+"Lsa","LmCompatibilityLevel");
            if(lm.HasValue)Record("lm",lm==5?"pass":lm<5?"review":"unknown","LmCompatibilityLevel = "+lm);
        });
        string ts=@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
        bool rdp=false;
        Safely(delegate{
            int? x=Reg(ts,"fDenyTSConnections")??Reg(Control+"Terminal Server","fDenyTSConnections");
            if(x.HasValue){rdp=x==0;Record("rdp",rdp?"review":"info",rdp?"İlke bağlantıya izin veriyor.":"İlke bağlantıyı reddediyor.");}
            x=Reg(ts,"Shadow");
            if(x>=0&&x<=4)Record("shadow",x==2?"high":x==4?"review":"info",new[]{"Kapalı","Onaylı tam denetim","Onaysız tam denetim","Onaylı izleme","Onaysız izleme"}[x.Value]);
            x=Reg(ts,"MaxDisconnectionTime");
            if(x.HasValue)Record("disconnect",x==0?"review":"info",x==0?"Sınır yok.":(x/60000)+" dakika.");
        });
        Safely(()=>Query(@"root\cimv2\TerminalServices","SELECT UserAuthenticationRequired FROM Win32_TSGeneralSetting WHERE TerminalName='RDP-Tcp'",o=>Flag("nla",o["UserAuthenticationRequired"],true,rdp)));
        foreach(string name in new[]{"RemoteRegistry","WinVNC4"}){
            Safely(delegate{
                string id=name=="RemoteRegistry"?"remote":"vnc";
                Record(id,"info","Bu adla hizmet görülmedi.");
                try{Query(Local,"SELECT StartMode,State FROM Win32_Service WHERE Name='"+name+"'",o=>Record(id,(string)o["State"]=="Running"||(string)o["StartMode"]=="Auto"?"review":"info",o["StartMode"]+" · "+o["State"]));}
                catch{results.Remove(id);}
            });
        }
        foreach(var ver in new[]{"1.0","1.1"})foreach(var role in new[]{"Client","Server"})
            Setting("tls"+ver.Replace(".","")+role[0],Control+@"SecurityProviders\SCHANNEL\Protocols\TLS "+ver+"\\"+role,"Enabled",0);
        Safely(()=>Smb("MSFT_SmbServerConfiguration",o=>{
            Flag("smbsign",o["RequireSecuritySignature"]);Flag("smb1",o["EnableSMB1Protocol"],false,true);
        }));
        Safely(()=>Smb("MSFT_SmbClientConfiguration",o=>{
            Flag("smbclient",o["RequireSecuritySignature"]);Flag("guestnet",o["EnableInsecureGuestLogons"],false);
        }));
    }
    static void Smb(string name,Action<ManagementBaseObject> read){
        using(var c=new ManagementClass(@"root\Microsoft\Windows\SMB:"+name))
        using(var res=c.InvokeMethod("GetConfiguration",null,new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(20)})){
            if(Convert.ToInt32(res["ReturnValue"])==0&&res["Output"]!=null)read((ManagementBaseObject)res["Output"]);
        }
    }
    static bool Broad(string sid,string label){
        var name=label.Split('\\').Last().ToUpperInvariant().Replace('İ','I').Replace('Ü','U');
        return Regex.IsMatch(sid,@"^S-1-(1-0|5-11|5-32-54[56]|5-21-\d+-\d+-\d+-513)$") ||
            Regex.IsMatch(name,@"^(EVERYONE|DOMAIN USERS|USERS|AUTHENTICATED USERS|TUM[ _-]*KULLANICILAR|HERKES|KULLANICILAR)$");
    }
    static void WithExport(bool policy,Action<string> consume){
        string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BTester","temp",Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var file=Path.Combine(dir,policy?"policy.inf":"gpo.html");
        var log=Path.Combine(dir,"export.log");
        try {
            var info=new ProcessStartInfo{
                FileName=Path.Combine(Environment.SystemDirectory,policy?"secedit.exe":"gpresult.exe"),
                WorkingDirectory=dir,UseShellExecute=false,CreateNoWindow=true,
                Arguments=policy?"/export /mergedpolicy /cfg policy.inf /areas USER_RIGHTS SECURITYPOLICY /log export.log /quiet":"/scope computer /h gpo.html"
            };
            using(var proc=Process.Start(info)){
                if(!proc.WaitForExit(90000)){proc.Kill();proc.WaitForExit(3000);return;}
                if(proc.ExitCode!=0||!File.Exists(file)||new FileInfo(file).Length>32*1024*1024)return;
            }
            consume(File.ReadAllText(file));
        } finally {
            Safely(()=>File.Delete(file));Safely(()=>File.Delete(log));Safely(()=>Directory.Delete(dir,false));
        }
    }
    void Accounts(){
        if(roleKnown&&!dc){
            foreach(string code in new[]{"544","555"}) Safely(delegate{
                Query(Local,"SELECT * FROM Win32_Group WHERE LocalAccount=TRUE AND SID='S-1-5-32-"+code+"'",o=>{
                    int n=0,wide=0;
                    using(var members=o.GetRelated("Win32_Account","Win32_GroupUser",null,null,null,null,false,new EnumerationOptions{Timeout=TimeSpan.FromSeconds(15)})) {
                        foreach(ManagementObject m in members)using(m){n++;if(Broad(Convert.ToString(m["SID"]),Convert.ToString(m["Name"])))wide++;}
                    }
                    Record(code=="544"?"admins":"rusers",wide>0?"high":"info",n+" doğrudan üye. Geniş grup göstergesi "+wide+".");
                });
            });
            Safely(delegate{
                int enabled=0,guests=0,noReq=0;
                Query(Local,"SELECT SID,Disabled,PasswordRequired FROM Win32_UserAccount WHERE LocalAccount=TRUE",o=>{
                    if(o["Disabled"]==null||Convert.ToBoolean(o["Disabled"]))return;
                    enabled++;if(Convert.ToString(o["SID"]).EndsWith("-501"))guests++;
                    if(o["PasswordRequired"]!=null&&!Convert.ToBoolean(o["PasswordRequired"]))noReq++;
                });
                Record("guest",guests>0?"high":"info","Etkin konuk hesabı sayısı "+guests+".");
                Record("accounts",noReq>0?"review":"info",enabled+" etkin yerel hesap. Parola gereksinimi kapalı "+noReq+".");
            });
        } else if(dc)foreach(var id in new[]{"admins","rusers","guest","accounts"})Record(id,"info","Etki alanı denetleyicisinde yerel hesaplar değerlendirilmedi.");
        WithExport(true,ReadPolicy);
    }
    internal void ReadPolicy(string text) {
        var values=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(string line in text.Split('\n')){
            int split=line.IndexOf('=');
            if(split>0)values[line.Substring(0,split).Trim()]=line.Substring(split+1).Trim();
        }
        foreach(string spec in new[]{"volume:SeManageVolumePrivilege","time:SeSystemtimePrivilege","rlogon:SeRemoteInteractiveLogonRight","rdeny:SeDenyRemoteInteractiveLogonRight"}){
            var pair=spec.Split(':');string val;if(!values.TryGetValue(pair[1],out val))continue;
            int n=0,wide=0,unresolved=0,extra=0;
            foreach(string raw in val.Split(',')){
                var sid=raw.Trim().TrimStart('*');if(sid.Length==0)continue;n++;
                string name=sid;
                if(sid.StartsWith("S-1-"))try{name=new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;}catch{unresolved++;}
                if(Broad(sid,name))wide++;
                if(sid!="S-1-5-32-544" && !(pair[0]=="time" && sid=="S-1-5-19"))extra++;
            }
            var state=pair[0]=="rdeny"?"info":wide>0?"high":unresolved>0?"unknown":extra>0&&pair[0]!="rlogon"?"review":"info";
            Record(pair[0],state,n+" atama. Geniş grup göstergesi "+wide+". Çözümlenemeyen "+unresolved+".");
        }
        foreach(var spec in new[]{"lock:LockoutBadCount","length:MinimumPasswordLength","clear:ClearTextPassword","complex:PasswordComplexity"}){
            var pair=spec.Split(':');string val;int n;
            if(!values.TryGetValue(pair[1],out val)||!Int32.TryParse(val,out n))continue;
            if(pair[0]=="complex"||pair[0]=="clear")Flag(pair[0],n,pair[0]=="complex",pair[0]=="clear");
            else Record(pair[0],n==0?"review":"info",pair[0]=="lock"?n+" deneme. Sıfır kilitleme yok demektir.":n+" karakter.");
        }
    }
    void GroupPolicy(){WithExport(false,ReadGpo);}
    internal void ReadGpo(string text){
        int total=0,bad=0;
        foreach(Match m in Regex.Matches(text,@"AD\s*\((\d+)\)\s*,\s*SYSVOL\s*\((\d+)\)",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant)){
            total++;if(m.Groups[1].Value!=m.Groups[2].Value)bad++;
        }
        if(total>0)Record("gpover",bad>0?"review":"info",total+" sürüm çifti. Farklı olan "+bad+".");
        var errors=Regex.Matches(text,@"(?:Hata Kodu|Error Code)\s*:\s*(0x[0-9a-f]{8})",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant).Cast<Match>().Select(m=>m.Groups[1].Value.ToLowerInvariant()).Where(t=>t!="0x00000000").Distinct().ToList();
        Record("gpoerr",errors.Count>0?"review":"info",errors.Count>0?"Hata kodları "+String.Join(", ",errors.Take(8)):"Tanınan Türkçe veya İngilizce hata kodu kalıbı yok.");
    }
    void Event(string id,string log,string provider,int days,params int[] ids){
        Safely(delegate{
            var clauses=String.Join(" or ",ids.Select(i=>"EventID="+i));
            var q="*[System["+(provider.Length==0?"":"Provider[@Name='"+provider+"'] and ")+"("+clauses+") and TimeCreated[timediff(@SystemTime) <= "+(days*86400000L)+"]]]";
            using(var reader=new EventLogReader(new EventLogQuery(log,PathType.LogName,q){ReverseDirection=true})){
                using(var hit=reader.ReadEvent()){
                    bool backup=id=="backup";
                    Record(id,hit==null?(backup?"unknown":"info"):(backup?"info":"review"),"Son "+days+" gün içinde "+(hit!=null?"eşleşen son olay "+hit.Id+".":"eşleşme görülmedi."));
                }
            }
        });
    }
    void Events(){
        Event("logclear","Security","",30,1102);
        Event("groupchange","Security","",7,4732,4733);
        Event("audit","Security","",7,4719);
        Event("gpfail","System","Microsoft-Windows-GroupPolicy",7,1085,1030,1058);
        Event("gpext","Microsoft-Windows-GroupPolicy/Operational","",7,7016);
        Event("laps","Microsoft-Windows-LAPS/Operational","",7,10005,10101,10102,10103,10104);
        Event("backup","Microsoft-Windows-LAPS/Operational","",60,10018,10029);
        Event("avhit","Microsoft-Windows-Windows Defender/Operational","",7,1116);
        Event("avoff","Microsoft-Windows-Windows Defender/Operational","",7,5001);
        Event("wufail","System","Microsoft-Windows-WindowsUpdateClient",14,20);
    }
    internal static string ToHtml(Finding[] rows){
        var data=Json.Serialize(rows).Replace("<","\\u003c").Replace(">","\\u003e").Replace("&","\\u0026");
        return Text("report.html").Replace("/*STYLE*/",Text("style.css")).Replace("/*LOGIC*/",Text("app.js")).Replace("/*DATA*/","window.auditRows="+data+";").Replace("/*CATALOG*/","window.catalog="+Text("catalog.json")+";");
    }
    internal static string Summary(Finding[] rows) {
        return Json.Serialize(new {format="btester/1",rows=rows.Select(x=>new{x.id,x.level}).ToArray()});
    }
    public static string Save(Finding[] rows){
        string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BTester","Reports",DateTime.Now.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N").Substring(0,6));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir,"Rapor.html"),ToHtml(rows));
        File.WriteAllText(Path.Combine(dir,"Ozet.json"),Summary(rows));
        return dir;
    }
 }
}
