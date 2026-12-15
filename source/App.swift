import SwiftUI
import AppKit
import Foundation
import Darwin
import SystemConfiguration
import Security
import Network

struct Rule: Codable, Identifiable, Equatable {
    var id = UUID(); var target: String; var action = "direct"; var enabled = true; var group = "General"
}
struct Profile: Codable, Identifiable, Equatable {
    var id = UUID(); var name = "Default"; var rules: [Rule] = []; var active = false
    var interface = ""; var dns = ""; var fallback = "block"; var upstream = "10808"
}
struct Settings: Codable { var profiles = [Profile()]; var selected = 0; var persian = true }
let fm = FileManager.default
let base = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/DirectRoute3", isDirectory: true)
let configURL = base.appendingPathComponent("policy.tsv")
let settingsURL = base.appendingPathComponent("settings.json")
let agentURL = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/co.directroute.v3.plist")
let engineURL = Bundle.main.resourceURL!.appendingPathComponent("engine")
func run(_ executable: String, _ args: [String]) -> (Int32,String) {
    let p = Process(); let pipe = Pipe(); p.executableURL = URL(fileURLWithPath: executable); p.arguments = args
    p.standardOutput = pipe; p.standardError = pipe
    do { try p.run(); let data = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit(); return (p.terminationStatus,String(decoding:data,as:UTF8.self)) } catch { return (127,error.localizedDescription) }
}
func atomic(_ data: Data,_ url: URL) throws { try data.write(to:url,options:.atomic); try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:url.path) }
func normalize(_ input: String) -> String? {
    var s=input.trimmingCharacters(in:.whitespacesAndNewlines).lowercased(); if s.isEmpty || s.count > 2048 || s.rangeOfCharacter(from:.controlCharacters) != nil { return nil }
    if s.hasPrefix("http://") || s.hasPrefix("https://") { guard let u=URLComponents(string:s),u.user==nil,u.password==nil,let host=u.url?.host else{return nil}; s=host }
    if s.hasPrefix("[") && s.hasSuffix("]") { s=String(s.dropFirst().dropLast()) }
    let pieces=s.split(separator:"/",omittingEmptySubsequences:false); if !pieces.isEmpty && pieces.count<=2 { let ip=String(pieces[0]); var v4=in_addr(); var v6=in6_addr(); let bits=inet_pton(AF_INET,ip,&v4)==1 ? 32 : inet_pton(AF_INET6,ip,&v6)==1 ? 128 : 0; if bits>0 { if pieces.count==1{return ip}; if let n=Int(pieces[1]),n>=0,n<=bits{return ip+"/"+String(n)};return nil } }
    let wild=s.hasPrefix("*."); if wild{s=String(s.dropFirst(2))}; if s.hasSuffix("."){s.removeLast()}; guard !s.contains("/"),!s.contains(":"),!s.contains("@"),!s.contains("%"),!s.contains("?"),!s.contains("#"),!s.contains("*"),!s.contains(" "),let host=URL(string:"https://"+s)?.host,host.utf8.count<=253 else{return nil}
    let labels=host.split(separator:".",omittingEmptySubsequences:false); guard labels.count>=2,labels.allSatisfy({l in !l.isEmpty && l.utf8.count<=63 && l.first != "-" && l.last != "-" && l.utf8.allSatisfy{(97...122).contains($0)||(48...57).contains($0)||$0==45}}), !host.utf8.allSatisfy({(48...57).contains($0)||$0==46}) else{return nil};return (wild ? "*." : "")+host
}

let journalURL = base.appendingPathComponent("proxy-ownership.plist")
let logDirURL = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DirectRoute3", isDirectory: true)
let logFileURL = logDirURL.appendingPathComponent("directroute.log")
let helperPath = "/Library/Application Support/DirectRoute3/route-helper"
func drLog(_ tag:String,_ msg:String) {
    try? fm.createDirectory(at:logDirURL,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
    let p=logFileURL.path; let bak=p+".1"
    var fd=open(p,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0o600)
    guard fd >= 0 else{return}
    var st=stat()
    if fstat(fd,&st)==0 && st.st_size >= 131072 {
        if flock(fd,LOCK_EX)==0 {
            if fstat(fd,&st)==0 && st.st_size >= 131072 {
                rename(p,bak); close(fd)
                fd=open(p,O_WRONLY|O_CREAT|O_TRUNC|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0o600)
                guard fd >= 0 else{return}
            } else { flock(fd,LOCK_UN) }
        }
    }
    let ts=ISO8601DateFormatter().string(from:Date())
    let clean=msg.replacingOccurrences(of:"\n",with:" ")
    let line=String("\(ts) [app] \(tag): \(clean)\n".prefix(510))
    line.withCString{ptr in _=Darwin.write(fd,ptr,strlen(ptr))}
    close(fd)
}
let pacPrefix = "http://127.0.0.1:18764/proxy.pac?rev="
func problem(_ s:String)->NSError { NSError(domain:"DirectRoute",code:1,userInfo:[NSLocalizedDescriptionKey:s]) }
func dictEqual(_ a:[String:Any],_ b:[String:Any])->Bool { NSDictionary(dictionary:a).isEqual(to:b) }
func flag(_ d:[String:Any],_ k:String)->Bool { (d[k] as? NSNumber)?.intValue == 1 }
let proxyFlags = ["HTTPEnable","HTTPSEnable","SOCKSEnable","FTPEnable","GopherEnable","RTSPEnable","ProxyAutoDiscoveryEnable","ProxyAutoConfigEnable"]
func hasProxy(_ d:[String:Any],allowOwn:Bool)->Bool {
    proxyFlags.contains { key in flag(d,key) && !(allowOwn && key == "ProxyAutoConfigEnable" && (d["ProxyAutoConfigURLString"] as? String ?? "").hasPrefix(pacPrefix)) }
}
struct LinkInfo: Equatable { let id:String; let name:String; let iface:String; let dns:String; let router:String }
func physicalLink()->LinkInfo? {
    guard let p=SCPreferencesCreate(nil,"DirectRoute" as CFString,nil),let set=SCNetworkSetCopyCurrent(p),let services=SCNetworkSetCopyServices(set) as? [SCNetworkService],let store=SCDynamicStoreCreate(nil,"DirectRoute" as CFString,nil,nil) else{return nil}
    func state(_ k:String)->[String:Any] { (SCDynamicStoreCopyValue(store,k as CFString) as? [String:Any]) ?? [:] }
    let primary=state("State:/Network/Global/IPv4")["PrimaryService"] as? String
    let order=SCNetworkSetGetServiceOrder(set) as? [String] ?? []
    var candidates:[LinkInfo]=[]
    for service in services where SCNetworkServiceGetEnabled(service) {
        guard let intf=SCNetworkServiceGetInterface(service),let bsd=SCNetworkInterfaceGetBSDName(intf) as String?,bsd.range(of:"^en[0-9]+$",options:.regularExpression) != nil else{continue}
        guard let id=SCNetworkServiceGetServiceID(service) as String? else{continue}
        let v4=state("State:/Network/Service/\(id)/IPv4"),v6=state("State:/Network/Service/\(id)/IPv6")
        guard v4["Router"] != nil || v6["Router"] != nil else{continue}
        // Use resolver attached to the physical service, not the global VPN resolver.
        var servers=state("State:/Network/Service/\(id)/DNS")["ServerAddresses"] as? [String] ?? []
        if let dns=SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeDNS),let conf=SCNetworkProtocolGetConfiguration(dns) as? [String:Any],let configured=conf["ServerAddresses"] as? [String],!configured.isEmpty { servers=configured }
        // No silent hard-coded public DNS fallback. Scoped link-local IPv6 is not supported by engine.
        let resolver=servers.first { s in var a=in_addr();var b=in6_addr();return inet_pton(AF_INET,s,&a)==1 || (inet_pton(AF_INET6,s,&b)==1 && !s.lowercased().hasPrefix("fe80:")) } ?? ""
        candidates.append(LinkInfo(id:id,name:SCNetworkServiceGetName(service) as String? ?? bsd,iface:bsd,dns:resolver,router:(v4["Router"] as? String) ?? ""))
    }
    if let p=candidates.first(where:{$0.id==primary}) {return p}
    return candidates.sorted { (order.firstIndex(of:$0.id) ?? Int.max) < (order.firstIndex(of:$1.id) ?? Int.max) }.first
}
final class ProxyOwner {
    var auth:AuthorizationRef?
    deinit { if let a=auth { AuthorizationFree(a,[]) } }
    func prefs() throws -> SCPreferences {
        if auth == nil { var a:AuthorizationRef?;guard AuthorizationCreate(nil,nil,[],&a)==errAuthorizationSuccess,let a=a else{throw problem("مجوز شبکه در دسترس نیست.")};auth=a }
        guard let p=SCPreferencesCreateWithAuthorization(nil,"DirectRoute" as CFString,nil,auth) else{throw problem("تنظیمات شبکه در دسترس نیست.")};return p
    }
    func proto(_ p:SCPreferences,_ id:String)throws->SCNetworkProtocol {
        guard let service=SCNetworkServiceCopy(p,id as CFString),let pr=SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies),SCNetworkProtocolGetEnabled(pr) else{throw problem("سرویس پراکسی شبکه در دسترس نیست.")};return pr
    }
    func config(_ pr:SCNetworkProtocol)->[String:Any] { SCNetworkProtocolGetConfiguration(pr) as? [String:Any] ?? [:] }
    func journal()throws->[String:Any]? {
        guard fm.fileExists(atPath:journalURL.path) else{return nil}
        let d=try Data(contentsOf:journalURL);guard let j=try PropertyListSerialization.propertyList(from:d,options:[],format:nil) as? [String:Any],j["service"] is String,j["original"] is [String:Any],j["applied"] is [String:Any] else{throw problem("نسخه پشتیبان تنظیمات شبکه نامعتبر است.")};return j
    }
    func writeJournal(_ j:[String:Any])throws {try atomic(PropertyListSerialization.data(fromPropertyList:j,format:.binary,options:0),journalURL)}
    func apply(_ p:SCPreferences,_ pr:SCNetworkProtocol,_ d:[String:Any])throws {
        guard SCNetworkProtocolSetConfiguration(pr,d as CFDictionary),SCPreferencesCommitChanges(p),SCPreferencesApplyChanges(p) else{throw problem("تغییر شبکه کامل نشد؛ دکمه خاموش/بازیابی را بزنید.")}
    }
    func enable(_ link:LinkInfo)throws {
        let p = try SCPreferencesCreate(nil,"DirectRoute" as CFString,nil) ?? prefs()
        let pr=try proto(p,link.id),current=config(pr),old=try journal()
        var original=current
        if let old=old {
            guard old["service"] as? String == link.id,let previous=old["original"] as? [String:Any],let applied=old["applied"] as? [String:Any],dictEqual(current,applied)||dictEqual(current,previous)||(old["prior"] as? [String:Any]).map({dictEqual(current,$0)})==true else{throw problem("تنظیمات شبکه تغییر کرده؛ ابتدا بازیابی کنید.")};original=previous
        }
        let effective=SCDynamicStoreCopyProxies(nil) as? [String:Any] ?? [:]
        guard !hasProxy(original,allowOwn:false),!hasProxy(effective,allowOwn:old != nil) else{throw problem("پراکسی دیگری فعال است. برای حفظ VPN تغییری انجام نشد.")}
        let pacURL=pacPrefix+UUID().uuidString
        var next=original;next["ProxyAutoConfigEnable"]=1;next["ProxyAutoConfigURLString"]=pacURL
        try writeJournal(["service":link.id,"serviceName":link.name,"original":original,"applied":next,"prior":current])
        if fm.isExecutableFile(atPath:helperPath) {
            let r=run(helperPath,["pac-on",link.name,pacURL])
            if r.0 != 0 { drLog("ERR","pac-on failed: \(r.1)"); throw problem("تنظیم PAC از طریق helper ناموفق بود: \(r.1)") }
        } else {
            let ap=try prefs();guard SCPreferencesLock(ap,true) else{throw problem("تنظیمات شبکه قفل است یا مجوز داده نشده.")};defer{SCPreferencesUnlock(ap)};SCPreferencesSynchronize(ap)
            let apr=try proto(ap,link.id); try apply(ap,apr,next)
        }
    }
    func restore()throws {
        guard let j=try journal(),let id=j["service"] as? String,let original=j["original"] as? [String:Any],let applied=j["applied"] as? [String:Any] else{return}
        let p = try SCPreferencesCreate(nil,"DirectRoute" as CFString,nil) ?? prefs()
        let pr=try proto(p,id),current=config(pr)
        if !dictEqual(current,original) {
            let currentURL=current["ProxyAutoConfigURLString"] as? String
            let previous=(j["prior"] as? [String:Any])?["ProxyAutoConfigURLString"] as? String
            if let url=currentURL,url.hasPrefix(pacPrefix),(url == (applied["ProxyAutoConfigURLString"] as? String) || url == previous) {
                if fm.isExecutableFile(atPath:helperPath),let sName=(j["serviceName"] as? String) ?? (SCNetworkServiceCopy(p,id as CFString).flatMap{SCNetworkServiceGetName($0) as String?}) {
                    let r=run(helperPath,["pac-off",sName])
                    if r.0 != 0 { drLog("ERR","pac-off failed: \(r.1)"); throw problem("بازیابی PAC ناموفق بود: \(r.1)") }
                } else {
                    let ap=try prefs();guard SCPreferencesLock(ap,true) else{throw problem("مجوز بازیابی تنظیمات شبکه داده نشد.")};defer{SCPreferencesUnlock(ap)};SCPreferencesSynchronize(ap)
                    let apr=try proto(ap,id); var next=current
                    for key in ["ProxyAutoConfigEnable","ProxyAutoConfigURLString"] { next[key]=original[key] }
                    try apply(ap,apr,next)
                }
            } else if currentURL?.hasPrefix(pacPrefix)==true {
                throw problem("نشانی پراکسی محلی ناشناخته است؛ برای جلوگیری از بازنویسی، بازیابی متوقف شد.")
            }
        }
        try fm.removeItem(at:journalURL)
    }
    func status(_ link:LinkInfo)->Bool {
        guard let j=try? journal(),j["service"] as? String==link.id,let applied=j["applied"] as? [String:Any],let p=SCPreferencesCreate(nil,"DirectRoute status" as CFString,nil),let pr=try? proto(p,link.id),dictEqual(config(pr),applied) else{return false}
        let effective=SCDynamicStoreCopyProxies(nil) as? [String:Any] ?? [:]
        return flag(effective,"ProxyAutoConfigEnable") && (effective["ProxyAutoConfigURLString"] as? String) == (applied["ProxyAutoConfigURLString"] as? String) && !hasProxy(effective,allowOwn:true)
    }
}
final class Store:ObservableObject {
    @Published var settings=Settings(); @Published var input=""; @Published var message=""; @Published var network=""; @Published var running=false; @Published var owned=false; @Published var busy=false; @Published var hiddenDock=UserDefaults.standard.bool(forKey:"hideDock"); @Published var advanced=false; @Published var probe=""
    let owner=ProxyOwner(); var lastLink:LinkInfo?; var timer:Timer?; var onChange:(()->Void)?; var monitor=NWPathMonitor()
    var profile:Profile {get{settings.profiles[settings.selected]}set{settings.profiles[settings.selected]=newValue}}
    var fa:Bool{settings.persian}
    func t(_ f:String,_ e:String)->String{fa ? f:e}
    init(){
        do{try fm.createDirectory(at:base,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700]);if let d=try? Data(contentsOf:settingsURL){let x=try JSONDecoder().decode(Settings.self,from:d);guard valid(x) else{throw problem("تنظیمات قبلی نامعتبر است.")};settings=x}}catch{message=error.localizedDescription}
        owned=fm.fileExists(atPath:journalURL.path); refresh()
        monitor.pathUpdateHandler={ [weak self] _ in DispatchQueue.main.async{self?.refresh()} };monitor.start(queue:DispatchQueue(label:"DirectRoute.network"))
        timer=Timer.scheduledTimer(withTimeInterval:30,repeats:true){[weak self] _ in self?.refresh()}
        NSWorkspace.shared.notificationCenter.addObserver(forName:NSWorkspace.didWakeNotification,object:nil,queue:.main){[weak self] _ in self?.refresh()}
    }
    func valid(_ s:Settings)->Bool{ !s.profiles.isEmpty && s.profiles.count<=32 && s.profiles.indices.contains(s.selected) && s.profiles.allSatisfy{p in p.rules.count<=256 && Set(p.rules.map{$0.id}).count==p.rules.count && p.rules.allSatisfy{normalize($0.target)==$0.target && ["direct","upstream","block"].contains($0.action)}} }
    func save()throws {guard valid(settings) else{throw problem("فهرست نامعتبر است.")};try atomic(JSONEncoder().encode(settings),settingsURL)}
    func policy(_ active:Bool,_ link:LinkInfo?)throws {
        let p=profile
        let data="version\t1\nactive\t\(active ? 1:0)\ndefault\tsystem\ninterface\t\(link?.iface ?? "")\ndns\t\(link?.dns ?? "")\ngateway\t\(link?.router ?? "")\nupstream\t10808\n"+p.rules.filter{$0.enabled}.map{"rule\t\($0.action)\t\($0.target)\n"}.joined()
        let staging=base.appendingPathComponent("candidate.tsv");try atomic(Data(data.utf8),staging);defer{try? fm.removeItem(at:staging)}
        guard run(engineURL.path,[staging.path,"validate"]).0==0 else{throw problem("قوانین قابل اجرا نیستند.")};try atomic(Data(data.utf8),configURL)
    }
    func serviceReady()->Bool{let r=run("/bin/launchctl",["print","gui/\(getuid())/co.directroute.v3"]);return r.0==0 && r.1.contains("state = running")}
    func refresh(){
        guard !busy else{return};let wasRunning=running;owned=fm.fileExists(atPath:journalURL.path);let link=physicalLink();let live=serviceReady()
        let routes=run("/usr/sbin/netstat",["-rn"]).1;let tunnel=routes.components(separatedBy:.newlines).filter{$0.range(of:"\\butun[0-9]+\\b",options:.regularExpression) != nil && ($0.hasPrefix("default")||$0.hasPrefix("0/1")||$0.hasPrefix("128.0/1"))}
        network=(link.map{"\($0.name) · \($0.iface)"} ?? t("شبکه فیزیکی پیدا نشد","No physical network")) + (tunnel.isEmpty ? "" : t(" · مسیر تونل دیده شد"," · Tunnel route detected"))
        running=owned && live && (link.map{owner.status($0)} ?? false)
        if !running {lastLink=nil}
        if running,let link=link,link != lastLink {do{try policy(true,link);applyRoutes(link:link);lastLink=link}catch{running=false;message=error.localizedDescription}}
        if owned && !running && (message.isEmpty || wasRunning) {message=t("مسیر خودکار تأیید نشد. VPN/شبکه تغییر کرده یا موتور در دسترس نیست؛ دوباره فعال کنید یا بازیابی را بزنید.","Automatic setup not confirmed. Re-enable or restore.")}
        onChange?()
    }
    func toggle(){if owned {disable()}else{enable()}}
    @discardableResult func enable()->Bool{
        guard !busy else{return false};busy=true;defer{busy=false;refresh()}
        do{guard profile.rules.contains(where:{$0.enabled}) else{throw problem("ابتدا یک مقصد اضافه کنید.")};guard let link=physicalLink() else{throw problem("شبکه فیزیکی دارای مسیر معتبر پیدا نشد.")};guard serviceReady() else{throw problem("موتور فعال نیست. برنامه را دوباره نصب کنید.")}
            guard !profile.rules.contains(where:{$0.enabled && $0.action=="upstream"}) else{throw problem("قانون Upstream از نسخه قبلی وجود دارد؛ در بخش پیشرفته آن را غیرفعال یا حذف کنید.")}
            if profile.rules.contains(where:{$0.enabled && $0.action=="direct" && !$0.target.contains(":") && $0.target.range(of:"[a-z]",options:.regularExpression) != nil}) && link.dns.isEmpty {throw problem("DNS رابط فیزیکی پیدا نشد؛ برای اتصال دامنه تلاش نشد.")}
            if let j=try owner.journal(),j["service"] as? String != link.id {try owner.restore()}
            let prev=try? Data(contentsOf:configURL);try policy(true,link)
            do{try owner.enable(link)}catch{if let prev=prev{try? atomic(prev,configURL)};throw error}
            applyRoutes(link:link)
            profile.active=true;try? save();lastLink=link;message=t("تنظیم خودکار انجام شد؛ مسیر واقعی ترافیک هنوز اثبات نشده است.","Automatic setup applied; actual packet path not proven.");return true
        }catch{drLog("ERR","enable: \(error.localizedDescription)");message=error.localizedDescription;return false}
    }
    @discardableResult func disable()->Bool{guard !busy else{return false};busy=true;defer{busy=false;refresh()};do{clearRoutes();try owner.restore();try policy(false,nil);profile.active=false;try? save();lastLink=nil;message=t("تنظیمات قبلی شبکه بازگردانده شد.","Previous network settings restored.");return true}catch{drLog("ERR","disable: \(error.localizedDescription)");message=error.localizedDescription;return false}}
    func resolveIPv4(_ target:String)->[String] {
        let baseHost = target.hasPrefix("*.") ? String(target.dropFirst(2)) : target
        if baseHost.contains("/") { return [] }
        var a=in_addr(); if inet_pton(AF_INET,baseHost,&a)==1 { return [baseHost] }
        let hosts = baseHost.hasPrefix("www.") ? [baseHost] : [baseHost, "www." + baseHost]
        var out:[String]=[]
        for host in hosts {
            var hints=addrinfo(ai_flags:0,ai_family:AF_INET,ai_socktype:SOCK_STREAM,ai_protocol:0,ai_addrlen:0,ai_canonname:nil,ai_addr:nil,ai_next:nil)
            var res:UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(host,nil,&hints,&res)==0,let first=res else{continue}
            defer{freeaddrinfo(res)}
            var cur:UnsafeMutablePointer<addrinfo>?=first
            while let p=cur {
                if p.pointee.ai_family==AF_INET,let sa=p.pointee.ai_addr {
                    var buf=[CChar](repeating:0,count:Int(INET_ADDRSTRLEN))
                    var addr=sa.withMemoryRebound(to:sockaddr_in.self,capacity:1){$0.pointee.sin_addr}
                    if inet_ntop(AF_INET,&addr,&buf,socklen_t(INET_ADDRSTRLEN)) != nil { out.append(String(cString:buf)) }
                }
                cur=p.pointee.ai_next
            }
        }
        return Array(Set(out))
    }
    func isPublicIPv4(_ s:String)->Bool {
        var a=in_addr(); guard inet_pton(AF_INET,s,&a)==1 else{return false}
        let ip=UInt32(bigEndian:a.s_addr)
        let b0=(ip>>24)&0xff, b1=(ip>>16)&0xff
        return b0 != 0 && b0 != 10 && b0 != 127 && b0 < 224 && !(b0==169 && b1==254) && !(b0==172 && b1>=16 && b1<=31) && !(b0==192 && b1==168) && !(b0==100 && b1>=64 && b1<=127) && !(b0==198 && (b1==18 || b1==19))
    }
    func applyRoutes(link:LinkInfo) {
        guard !link.router.isEmpty else{return}
        clearRoutes()
        guard fm.isExecutableFile(atPath:helperPath) else{drLog("ERR","route-helper missing; install via pkg");return}
        let ips=Array(Set(profile.rules.filter{$0.enabled && $0.action=="direct"}.flatMap{resolveIPv4($0.target)})).filter{isPublicIPv4($0)}
        for ip in ips {
            let r=run(helperPath,["add",ip,link.router,link.iface])
            if r.0 != 0 { drLog("ERR","ifscope route add \(ip) on \(link.iface) failed: \(r.1)") }
        }
        if !ips.isEmpty,let d=try? JSONSerialization.data(withJSONObject:["iface":link.iface,"ips":ips]){try? atomic(d,base.appendingPathComponent("routes.json"))}
    }
    func clearRoutes() {
        let u=base.appendingPathComponent("routes.json")
        let dyn=base.appendingPathComponent("dynamic-routes.txt")
        var all:[String]=[]; var iface=lastLink?.iface ?? physicalLink()?.iface ?? "en0"
        if let d=try? Data(contentsOf:u),let obj=try? JSONSerialization.jsonObject(with:d) as? [String:Any] {
            if let f=obj["iface"] as? String { iface=f }
            if let ips=obj["ips"] as? [String] { all+=ips }
        }
        if let s=try? String(contentsOf:dyn,encoding:.utf8){all+=s.components(separatedBy:.newlines).filter{!$0.isEmpty}}
        let unique=Array(Set(all)).filter{isPublicIPv4($0)}
        if !unique.isEmpty,fm.isExecutableFile(atPath:helperPath) {
            for ip in unique { _=run(helperPath,["del",ip,iface]) }
        }
        try? fm.removeItem(at:u); try? fm.removeItem(at:dyn)
    }
    @discardableResult func change(_ edit:()->Void)->Bool{let old=settings;edit();do{try save()}catch{settings=old;message=error.localizedDescription;return false};if owned{let success=profile.rules.contains(where:{$0.enabled}) ? enable() : disable();if !success{settings=old;try? save();refresh();return false}}else{onChange?()};return true}
    func add(){let lines=input.components(separatedBy:.newlines).filter{!$0.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty};let rules=lines.compactMap(normalize);guard !rules.isEmpty,rules.count==lines.count else{message=t("آدرس معتبر وارد کنید.","Enter a valid destination.");return};let missing=Array(Set(rules)).filter{x in !profile.rules.contains(where:{$0.target==x})}.sorted();guard profile.rules.count+missing.count<=256 else{message="Maximum 256 rules";return};if change({var p=profile;p.rules += missing.map{Rule(target:$0)};profile=p}){input=""}}
    func remove(_ id:UUID){change{var p=profile;p.rules.removeAll{$0.id==id};profile=p}}
    func setEnabled(_ id:UUID,_ value:Bool){change{var p=profile;if let i=p.rules.firstIndex(where:{$0.id==id}){p.rules[i].enabled=value};profile=p}}
    func dock(_ hide:Bool){hiddenDock=hide;UserDefaults.standard.set(hide,forKey:"hideDock");NSApp.setActivationPolicy(hide ? .accessory:.regular);onChange?()}
    func test(_ target:String){guard let host=normalize(target),!host.hasPrefix("*."),!host.contains("/"),running else{probe=t("ابتدا برنامه را فعال کنید و یک میزبان مشخص وارد کنید.","Enable and enter a concrete host first.");return};probe=t("در حال آزمایش TCP…","Testing TCP…");DispatchQueue.global(qos:.utility).async{let r=run(engineURL.path,[configURL.path,"probe",host,"443"]);DispatchQueue.main.async{self.probe=r.1}}}
}
struct Content:View {
    @ObservedObject var s:Store
    var body:some View {
        VStack(alignment:.leading,spacing:18){
            HStack(spacing:12){Image(systemName:"arrow.triangle.branch").font(.system(size:29,weight:.semibold)).foregroundColor(.teal);VStack(alignment:.leading,spacing:3){Text("DirectRoute").font(.system(size:28,weight:.semibold));Text(s.t("اینترنت مستقیم برای مقصدهای انتخابی","Direct internet for selected destinations")).foregroundColor(.secondary)};Spacer();Button{ s.advanced.toggle() }label:{Image(systemName:"gearshape").font(.title2)}.buttonStyle(.borderless).help(s.t("تنظیمات","Settings"))}
            HStack{VStack(alignment:.leading,spacing:5){Text(s.running ? s.t("تنظیم خودکار فعال","Automatic setup active") : s.owned ? s.t("نیازمند بررسی","Needs attention") : s.t("خاموش","Off")).font(.headline).foregroundColor(s.running ? .teal : .secondary);Text(s.network).font(.caption).foregroundColor(.secondary);if s.running{Text(s.t("مسیر واقعی هنوز اثبات نشده است","Actual path not proven")).font(.caption2).foregroundColor(.secondary)}};Spacer();Button(s.owned ? s.t("خاموش / بازیابی","Off / restore") : s.t("روشن کردن","Turn on")){s.toggle()}.buttonStyle(.borderedProminent).tint(s.owned ? .gray:.teal).disabled(s.busy)}.padding(16).background(Color.secondary.opacity(0.09)).cornerRadius(13)
            HStack{TextField("example.com  /  *.example.com  /  IP",text:$s.input).textFieldStyle(.roundedBorder).onSubmit{s.add()};Button(s.t("افزودن","Add")){s.add()}}
            Text(s.t("مقصدها","Destinations")).font(.headline)
            if s.profile.rules.isEmpty {VStack(spacing:9){Image(systemName:"globe").font(.largeTitle);Text(s.t("هنوز مقصدی اضافه نشده","No destinations yet"));Text(s.t("برای همه زیردامنه‌ها از *.example.com استفاده کنید.","Use *.example.com for subdomains.")).font(.caption)}.foregroundColor(.secondary).frame(maxWidth:.infinity,maxHeight:.infinity)} else {List{ForEach(s.profile.rules){r in HStack{Toggle("",isOn:Binding(get:{r.enabled},set:{s.setEnabled(r.id,$0)})).labelsHidden();Text(r.target).font(.system(.body,design:.monospaced)).textSelection(.enabled);Spacer();if r.action != "direct"{Text(r.action).font(.caption).foregroundColor(.orange)};Button{ s.remove(r.id) }label:{Image(systemName:"trash")}.buttonStyle(.borderless).help(s.t("حذف","Remove"))}}}}
            if !s.message.isEmpty{Text(s.message).font(.caption).foregroundColor(.secondary).fixedSize(horizontal:false,vertical:true)}
            if s.owned && !s.running{Button(s.t("تشخیص و فعال‌سازی دوباره","Detect and re-enable")){s.enable()}}
            if s.advanced {Divider();Toggle(s.t("مخفی کردن آیکون Dock (Menu Bar باقی می‌ماند)","Hide Dock icon (keep menu bar)"),isOn:Binding(get:{s.hiddenDock},set:{s.dock($0)}));Toggle("فارسی",isOn:Binding(get:{s.settings.persian},set:{v in s.settings.persian=v;try? s.save();s.onChange?()}));Button(s.t("بازخوانی وضعیت شبکه","Refresh network")){s.refresh()};Button(s.t("مشاهده لاگ خطا","Open error log")){if !fm.fileExists(atPath:logFileURL.path){drLog("INFO","log initialized")};NSWorkspace.shared.open(logFileURL)};if let first=s.profile.rules.first(where:{$0.enabled && !$0.target.hasPrefix("*.") && !$0.target.contains("/")}){Button(s.t("آزمایش اتصال: ","Test connection: ")+first.target){s.test(first.target)}};if !s.probe.isEmpty{Text(s.probe).font(.caption).textSelection(.enabled)};Text(s.t("تنظیمات سیستم به‌صورت خودکار اعمال می‌شوند. برنامه‌های ناسازگار با پراکسی سیستم تحت پوشش نیستند.","System settings are applied automatically. Apps ignoring system proxy are not covered.")).font(.caption).foregroundColor(.secondary)}
        }.padding(24).frame(minWidth:510,minHeight:430)
    }
}
final class Delegate:NSObject,NSApplicationDelegate,NSWindowDelegate {
    var store:Store!;var window:NSWindow!;var item:NSStatusItem!
    func applicationDidFinishLaunching(_ notification:Notification){store=Store();item=NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength);window=NSWindow(contentViewController:NSHostingController(rootView:Content(s:store)));window.title="DirectRoute";window.styleMask=[.titled,.closable,.miniaturizable,.resizable];window.setContentSize(NSSize(width:560,height:540));window.isReleasedWhenClosed=false;window.delegate=self;window.center();store.onChange={[weak self] in self?.menu()};store.dock(store.hiddenDock);menu();show()}
    func menu(){guard item != nil else{return};item.button?.image=NSImage(systemSymbolName:store.running ? "arrow.triangle.branch" : "arrow.triangle.branch",accessibilityDescription:"DirectRoute");item.button?.image?.isTemplate=true;item.button?.appearsDisabled = !store.running;let m=NSMenu();func add(_ title:String,_ sel:Selector){let x=NSMenuItem(title:title,action:sel,keyEquivalent:"");x.target=self;m.addItem(x)};let status=NSMenuItem(title:store.running ? store.t("تنظیم فعال (مسیر تأیید نشده)","Setup active (path unverified)") : store.owned ? store.t("نیازمند بررسی","Needs attention") : store.t("خاموش","Off"),action:nil,keyEquivalent:"");m.addItem(status);m.addItem(.separator());add(store.owned ? store.t("خاموش / بازیابی","Off / restore") : store.t("روشن کردن","Turn on"),#selector(toggle));add(store.t("مدیریت مقصدها","Manage destinations"),#selector(show));add(store.t("بازخوانی وضعیت","Refresh status"),#selector(refresh));add(store.hiddenDock ? store.t("نمایش آیکون Dock","Show Dock icon") : store.t("مخفی کردن Dock","Hide Dock icon"),#selector(dock));m.addItem(.separator());add(store.t("خروج و بازیابی شبکه","Quit and restore network"),#selector(quit));item.menu=m}
    @objc func show(){window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)}
    @objc func toggle(){store.toggle();if !store.running && store.owned{show()}}
    @objc func refresh(){store.refresh()}
    @objc func dock(){store.dock(!store.hiddenDock)}
    @objc func quit(){NSApp.terminate(nil)}
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool{false}
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool{show();return true}
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {if store.owned{store.disable();if store.owned{show();return .terminateCancel}};return .terminateNow}
}
@main struct Entry {static func main(){let app=NSApplication.shared;let d=Delegate();app.delegate=d;app.run();withExtendedLifetime(d){}}}
