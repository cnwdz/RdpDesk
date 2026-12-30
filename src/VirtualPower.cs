using System;
using System.IO;
using System.Net;
using System.Text;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Management;
using System.Threading;
using System.Xml;
using System.Xml.Linq;
using System.Net.Security;

namespace RdpDesk
{
    internal enum DeviceKind { HyperV, EsxiHost, EsxiVm }
    internal sealed class Device
    {
        public string Ip {get;private set;}
        public DeviceKind Kind {get;private set;}
        public string Label {get{return Kind==DeviceKind.HyperV?Ui.T("Hyper-V 虚拟机"):Kind==DeviceKind.EsxiHost?Ui.T("ESXi 主机"):Ui.T("ESXi 虚拟机");}}
        public string Display {get{return Ip+"    "+Label;}}
        internal readonly string Host,Id,User,Secret,Mac,Pin;
        internal Device(string ip,DeviceKind kind,string host,string id,string user,string secret,string mac,string pin)
        {
            Ip=AccessRequest.ParseIp(ip);
            Kind=kind;
            if(!Enum.IsDefined(typeof(DeviceKind),kind))throw new FormatException(Ui.T("请选择设备类型。"));
            Mac=AccessRequest.ParseMac(mac);
            Host=kind==DeviceKind.EsxiHost ? Ip : host.Trim();
            if(kind==DeviceKind.HyperV && Host=="") Host=".";
            if(Host!="." || kind!=DeviceKind.HyperV)
            {
                IPAddress address;
                if(IPAddress.TryParse(Host,out address))
                {
                    if(!Site.IsPrivateTarget(address) || Host!=address.ToString())throw new FormatException(Ui.T("请填写内网宿主机 IP 或 DNS 名称。"));
                }
                else if(Uri.CheckHostName(Host)!=UriHostNameType.Dns || Host.Length>253)
                    throw new FormatException(Ui.T("请填写宿主机的 IP 或 DNS 名称。"));
            }
            IPAddress wolAddress;
            if(kind==DeviceKind.HyperV && Host=="." && Mac!="")
                throw new FormatException(Ui.T("宿主机关机后，本机中继也会停止。请在另一台常开电脑运行中继并填写宿主机 IP。"));
            if(Mac!="" && !IPAddress.TryParse(Host,out wolAddress))
                throw new FormatException(Ui.T("连带唤醒宿主机需要填写内网 IP。本机或 DNS 名称请留空物理 MAC。"));
            if(kind!=DeviceKind.EsxiHost && Ip==Host)throw new FormatException(Ui.T("虚拟机 IP 与宿主机地址不能相同。"));
            Guid guid;
            if(kind!=DeviceKind.EsxiHost && (!Guid.TryParse(id.Trim(),out guid) || guid==Guid.Empty))
                throw new FormatException(Ui.T("请填写有效的虚拟机 UUID。"));
            Id=kind==DeviceKind.EsxiHost?"":Guid.Parse(id.Trim()).ToString("D");
            User=kind==DeviceKind.EsxiHost?"":user.Trim();
            Secret=kind==DeviceKind.EsxiHost?"":secret;
            if(kind==DeviceKind.EsxiHost && Mac=="") throw new FormatException(Ui.T("ESXi 主机需要物理网卡的 MAC。"));
            if(kind==DeviceKind.EsxiVm && (User=="" || Secret==""))throw new FormatException(Ui.T("请填写 ESXi 管理账号和密码。"));
            if(kind==DeviceKind.HyperV && (User=="")!=(Secret==""))throw new FormatException(Ui.T("Hyper-V 账号和密码请一起填写或一起留空。"));
            if(kind==DeviceKind.HyperV && Host=="." && User!="")throw new FormatException(Ui.T("本地 Hyper-V 使用运行中继的 Windows 身份，请将账号和密码留空。"));
            Pin=kind==DeviceKind.EsxiVm?pin.Trim().Replace(":","").Replace(" ","").Replace("-","").ToUpperInvariant():"";
            if(Pin!="" && !System.Text.RegularExpressions.Regex.IsMatch(Pin,@"\A[0-9A-F]{64}\z"))throw new FormatException(Ui.T("请填写完整的 SHA-256 证书指纹，或留空使用系统信任。"));
        }
    }

    internal sealed class Devices
    {
        private readonly string path;
        private volatile Dictionary<string,Device> entries=new Dictionary<string,Device>();
        internal Devices(string path,DataProtectionScope scope=DataProtectionScope.CurrentUser)
        {
            this.path=path;
            if(!File.Exists(path))return;
            var bytes=ProtectedData.Unprotect(File.ReadAllBytes(path),null,scope);
            try
            {
                using(var reader=new BinaryReader(new MemoryStream(bytes)))
                {
                    if(reader.ReadString()!="Devices1")throw new InvalidDataException();
                    int count=reader.ReadInt32();
                    if(count<0 || count>253)throw new InvalidDataException();
                    for(int i=0;i<count;i++)
                    {
                        var d=new Device(reader.ReadString(),(DeviceKind)reader.ReadInt32(),reader.ReadString(),reader.ReadString(),
                            reader.ReadString(),reader.ReadString(),reader.ReadString(),reader.ReadString());
                        entries.Add(d.Ip,d);
                    }
                }
            }
            finally {Array.Clear(bytes,0,bytes.Length);}
        }
        internal Device Lookup(string ip) {Device item;entries.TryGetValue(ip,out item);return item;}
        internal List<Device> List(){return entries.Values.OrderBy(x=>x.Ip).ToList();}
        internal void Change(Device old,Device next)
        {
            var copy=new Dictionary<string,Device>(entries);
            if(old!=null)copy.Remove(old.Ip);
            if(next!=null)
            {
                if(copy.ContainsKey(next.Ip))throw new FormatException(Ui.T("该 IP 已登记，请选择对应条目编辑。"));
                copy.Add(next.Ip,next);
            }
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            using(var output=new MemoryStream())
            using(var w=new BinaryWriter(output))
            {
                w.Write("Devices1");w.Write(copy.Count);
                foreach(var d in copy.Values)
                {
                    w.Write(d.Ip);w.Write((int)d.Kind);w.Write(d.Host);w.Write(d.Id);w.Write(d.User);
                    w.Write(d.Secret);w.Write(d.Mac);w.Write(d.Pin);
                }
                w.Flush();
                var bytes=output.ToArray();
                var temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
                try
                {
                    File.WriteAllBytes(temp,ProtectedData.Protect(bytes,null,DataProtectionScope.CurrentUser));
                    if(File.Exists(path))File.Replace(temp,path,null);else File.Move(temp,path);
                    entries=copy;
                }
                finally {Array.Clear(bytes,0,bytes.Length);if(File.Exists(temp))File.Delete(temp);}
            }
        }
    }

    internal static class VirtualPower
    {
        // After a cold boot, RPC or HTTPS may accept connections before the
        // hypervisor inventory is available. Only retry read-only initialization.
        internal static Phase Start(Device d,Func<bool> cancelled,bool hostWoken)
        {
            if(!hostWoken)return TryStart(d,cancelled,()=>{});
            return StartWhenReady(d,cancelled,TryStart,()=>Thread.Sleep(3000));
        }
        internal static Phase StartWhenReady(Device d,Func<bool> cancelled,
            Func<Device,Func<bool>,Action,Phase> attempt,Action delay)
        {
            bool submitted=false;
            for(int i=0;;i++)
            {
                if(cancelled())return Phase.Stopped;
                Phase result=attempt(d,cancelled,()=>submitted=true);
                // VMMS may return an empty inventory for a while after RPC starts.
                // Only a cold Hyper-V host can retry this exact-ID lookup.
                bool transient=result==Phase.ProviderError ||
                    (d.Kind==DeviceKind.HyperV && result==Phase.VmMissing);
                int retries=d.Kind==DeviceKind.HyperV?24:12;
                if(d.Mac=="" || submitted || i>=retries || !transient)return result;
                if(cancelled())return Phase.Stopped;
                delay();
            }
        }
        private static Phase TryStart(Device d,Func<bool> cancelled,Action submitting)
        {
            try
            {
                if(cancelled())return Phase.Stopped;
                if(d.Kind==DeviceKind.HyperV)return HyperV(d,cancelled,submitting);
                if(d.Kind==DeviceKind.EsxiVm)return new Esxi(d).Power(cancelled,submitting);
                return Phase.NoDevice;
            }
            catch(UnauthorizedAccessException){return Phase.HostDenied;}
            catch(ManagementException e){return e.ErrorCode==ManagementStatus.AccessDenied?Phase.HostDenied:Phase.ProviderError;}
            catch(System.Runtime.InteropServices.COMException e){return e.ErrorCode==unchecked((int)0x80070005) || e.ErrorCode==unchecked((int)0x8007052E)?Phase.HostDenied:Phase.ProviderError;}
            catch(WebException e)
            {
                var response=e.Response as HttpWebResponse;
                if(response!=null)response.Close();
                return e.Status==WebExceptionStatus.TrustFailure || e.Status==WebExceptionStatus.SecureChannelFailure?Phase.Certificate:Phase.ProviderError;
            }
            catch(InvalidDataException){return Phase.ProviderError;}
            catch(XmlException){return Phase.ProviderError;}
            catch(IOException){return Phase.ProviderError;}
            catch(InvalidOperationException){return Phase.ProviderError;}
            catch(ArgumentException){return Phase.ProviderError;}
            catch(TimeoutException){return Phase.ProviderError;}
        }

        internal static bool Running(int state){return state==2;}
        internal static bool Startable(int state){return state==3 || state==6 || state==9 || state==32768 || state==32769;}
        internal static Phase EnsureHyperV(Func<int> readState,Func<uint> start,Func<bool> cancelled,Action delay)
        {
            bool issued=false;
            for(int i=0;i<85;i++)
            {
                if(cancelled())return Phase.Stopped;
                int state=readState();
                if(Running(state))return Phase.Powered;
                if(!issued && Startable(state))
                {
                    if(cancelled())return Phase.Stopped;
                    uint code=start();
                    if(code!=0 && code!=4096)return Phase.StartFailed;
                    issued=true;
                }
                else if(!issued && state!=10 && state!=32770 && state!=32777)return Phase.StartFailed;
                delay();
            }
            return Phase.StartFailed;
        }
        private static Phase HyperV(Device d,Func<bool> cancelled,Action submitting)
        {
            var options=new ConnectionOptions {Authentication=System.Management.AuthenticationLevel.PacketPrivacy,
              Impersonation=ImpersonationLevel.Impersonate,Timeout=TimeSpan.FromSeconds(12)};
            if(d.User!=""){options.Username=d.User;options.Password=d.Secret;}
            var scope=new ManagementScope(@"\\"+d.Host+@"\root\virtualization\v2",options);
            scope.Connect();
            if(cancelled())return Phase.Stopped;
            using(var query=new ManagementObjectSearcher(scope,new ObjectQuery(
                "SELECT * FROM Msvm_ComputerSystem WHERE Name = '"+d.Id+"'"),new EnumerationOptions { Timeout=TimeSpan.FromSeconds(12) }))
            using(var list=query.Get())
            {
                foreach(ManagementObject vm in list)
                using(vm)
                {
                    return EnsureHyperV(
                        ()=>{vm.Get();return Convert.ToInt32(vm["EnabledState"]);},
                        ()=>{
                            using(var args=vm.GetMethodParameters("RequestStateChange"))
                            {
                                args["RequestedState"]=(ushort)2;
                                if(cancelled())return (uint)1;
                                submitting();
                                using(var result=vm.InvokeMethod("RequestStateChange",args,new InvokeMethodOptions{Timeout=TimeSpan.FromSeconds(15)}))
                                    return Convert.ToUInt32(result["ReturnValue"]);
                            }
                        },cancelled,()=>Thread.Sleep(1000));
                }
            }
            return Phase.VmMissing;
        }
    }

    internal sealed class Esxi
    {
        private readonly Device device;
        private readonly CookieContainer cookies=new CookieContainer();
        private readonly string endpoint;
        private readonly Func<string,string,XDocument> transport;
        internal Esxi(Device device,Func<string,string,XDocument> fake=null)
        {
            this.device=device;
            endpoint="https://"+device.Host+"/sdk";
            transport=fake??Call;
        }
        private static string Escape(string s){return SecurityElement.Escape(s);}
        private static string Ref(string name,string type,string id)
        {
            return "<"+name+" type=\""+type+"\">"+Escape(id)+"</"+name+">";
        }
        private static string Value(XContainer xml,string name)
        {
            var node=xml.Descendants().FirstOrDefault(e=>e.Name.LocalName==name);
            return node==null?"":node.Value.Trim();
        }
        private XDocument Parse(Stream stream)
        {
            using(var reader=XmlReader.Create(stream,new XmlReaderSettings{DtdProcessing=DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=1048576}))
                return XDocument.Load(reader);
        }
        private XDocument Call(string method,string body)
        {
            var request=(HttpWebRequest)WebRequest.Create(endpoint);
            request.Method="POST";request.Timeout=request.ReadWriteTimeout=12000;
            request.KeepAlive=false;
            request.AllowAutoRedirect=false;request.Proxy=null;request.CookieContainer=cookies;
            request.ContentType="text/xml; charset=utf-8";
            request.Headers["SOAPAction"]="\"urn:vim25/6.5\"";
            request.ServerCertificateValidationCallback=(sender,cert,chain,errors)=>{
                if(device.Pin=="")return errors==SslPolicyErrors.None;
                if(cert==null)return false;
                using(var sha=SHA256.Create())
                    return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-","")==device.Pin;
            };
            string xml="<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><"+method+
                " xmlns=\"urn:vim25\">"+body+"</"+method+"></soap:Body></soap:Envelope>";
            byte[] bytes=Encoding.UTF8.GetBytes(xml);
            request.ContentLength=bytes.Length;
            using(var output=request.GetRequestStream())output.Write(bytes,0,bytes.Length);
            WebResponse reply;
            try {reply=request.GetResponse();}
            catch(WebException e)
            {
                var response=e.Response as HttpWebResponse;
                if(response==null)throw;
                if(response.StatusCode==HttpStatusCode.Unauthorized || response.StatusCode==HttpStatusCode.Forbidden)
                {
                    response.Close();
                    throw new UnauthorizedAccessException();
                }
                reply=response;
            }
            using(reply)
            using(var stream=reply.GetResponseStream())return Parse(stream);
        }
        private XDocument Invoke(string method,string body)
        {
            var doc=transport(method,body);
            if(doc.Descendants().Any(e=>e.Name.LocalName=="Fault"))
            {
                if(doc.Descendants().Any(e=>e.Name.LocalName.StartsWith("InvalidLogin") || e.Name.LocalName.StartsWith("NoPermission") ||
                    e.Name.LocalName.StartsWith("NotAuthenticated")))throw new UnauthorizedAccessException();
                throw new InvalidDataException("vSphere API fault");
            }
            if(!doc.Descendants().Any(e=>e.Name.LocalName==method+"Response"))throw new InvalidDataException();
            return doc;
        }
        private string Property(string collector,string type,string id,string path)
        {
            var doc=Invoke("RetrievePropertiesEx",Ref("_this","PropertyCollector",collector)+
                "<specSet><propSet><type>"+type+"</type><pathSet>"+path+"</pathSet></propSet><objectSet>"+
                Ref("obj",type,id)+"<skip>false</skip></objectSet></specSet><options/>");
            return Value(doc,"val");
        }
        internal Phase Power(Func<bool> cancelled,Action submitting=null)
        {
            if(cancelled())return Phase.Stopped;
            var content=Invoke("RetrieveServiceContent",Ref("_this","ServiceInstance","ServiceInstance"));
            string manager=Value(content,"sessionManager"),search=Value(content,"searchIndex"),collector=Value(content,"propertyCollector");
            if(manager=="" || search=="" || collector=="")return Phase.ProviderError;
            string session=Ref("_this","SessionManager",manager);
            if(cancelled())return Phase.Stopped;
            Invoke("Login",session+"<userName>"+Escape(device.User)+"</userName><password>"+Escape(device.Secret)+"</password>");
            try
            {
                if(cancelled())return Phase.Stopped;
                var found=Invoke("FindAllByUuid",Ref("_this","SearchIndex",search)+"<uuid>"+device.Id+
                    "</uuid><vmSearch>true</vmSearch><instanceUuid>false</instanceUuid>");
                var matches=found.Descendants().Where(e=>e.Name.LocalName=="returnval" && (string)e.Attribute("type")=="VirtualMachine").ToList();
                if(matches.Count!=1)return Phase.VmMissing;
                string vm=matches[0].Value.Trim();
                string state=Property(collector,"VirtualMachine",vm,"runtime.powerState");
                if(state=="poweredOn")return Phase.Powered;
                if(state!="poweredOff" && state!="suspended")return Phase.ProviderError;
                if(cancelled())return Phase.Stopped;
                if(submitting!=null)submitting();
                var power=Invoke("PowerOnVM_Task",Ref("_this","VirtualMachine",vm));
                var task=Value(power,"returnval");
                if(task=="")return Phase.StartFailed;
                for(int i=0;i<80;i++)
                {
                    if(cancelled())return Phase.Stopped;
                    string progress=Property(collector,"Task",task,"info.state");
                    if(progress=="error")return Phase.StartFailed;
                    if(progress=="success")
                        return Property(collector,"VirtualMachine",vm,"runtime.powerState")=="poweredOn"?Phase.Powered:Phase.StartFailed;
                    Thread.Sleep(1000);
                }
                return Phase.StartFailed;
            }
            finally
            {
                try {Invoke("Logout",session);}
                catch(Exception e) {System.Diagnostics.Debug.WriteLine(e.GetType().Name);}
            }
        }
    }
}
