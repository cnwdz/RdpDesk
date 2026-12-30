using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using Microsoft.Win32;

namespace RdpDesk
{
    // The service has no interactive profile. Only its dedicated virtual account,
    // administrators and SYSTEM can access the machine-protected snapshot.
    internal sealed class ServiceData : IDisposable
    {
        internal readonly Pairing Pair;
        internal readonly Devices Devices;
        internal readonly Users Users;
        internal readonly IPAddress Source;
        internal static IPAddress ParseSource(bool wan,string text,IPAddress local)
        {
            string value=text.Trim();
            if(wan && value=="")return null;
            IPAddress address;
            if(!IPAddress.TryParse(value,out address) || address.AddressFamily!=AddressFamily.InterNetwork ||
                address.ToString()!=value || IPAddress.IsLoopback(address) ||
                address.GetAddressBytes()[0]==0 || address.GetAddressBytes()[0]>=224 ||
                (!wan && (!Site.IsRelaySource(address) || address.Equals(local))))
                throw new FormatException(Ui.T(wan?"请填写控制端出口 IPv4，或留空使用配对和账号验证。":"请填写控制端的 VPN 地址或同一局域网内的 IPv4 地址，不能填写中继本机。"));
            return address;
        }
        internal ServiceData(string file,DataProtectionScope scope)
        {
            var settings=File.ReadAllLines(file+".settings");
            if(settings.Length<4 || (settings[0]!="wan" && settings[0]!="vpn"))throw new InvalidDataException();
            Users=new Users(file+".users",null,scope);
            Devices=new Devices(file+".devices",scope);
            if(Users.List().Count==0)throw new InvalidDataException();
            Pair=Pairing.Load(file,scope);
            if(Pair==null || Pair.Identity==null)throw new InvalidDataException();
            try
            {
                if(DateTime.Now<Pair.Identity.NotBefore || DateTime.Now>=Pair.Identity.NotAfter)throw new InvalidDataException();
                Source=ParseSource(settings[0]=="wan",settings[3],Pair.Host);
            }
            catch {Dispose();throw;}
        }
        internal static void Publish(string from,string dest)
        {
            using(var valid=new ServiceData(from,DataProtectionScope.CurrentUser))
            {
                // Write the settings last. Incomplete snapshots cannot start a listener.
                File.Delete(dest+".settings");
                foreach(var suffix in new[]{"",".users",".devices"})
                {
                    if(suffix==".devices" && !File.Exists(from+suffix))
                    {
                        File.Delete(dest+suffix);
                        continue;
                    }
                    var plain=ProtectedData.Unprotect(File.ReadAllBytes(from+suffix),null,DataProtectionScope.CurrentUser);
                    try {File.WriteAllBytes(dest+suffix,ProtectedData.Protect(plain,null,DataProtectionScope.LocalMachine));}
                    finally {Array.Clear(plain,0,plain.Length);}
                }
                var mode=File.ReadAllLines(from+".settings")[0];
                File.WriteAllLines(dest+".settings",new[]{mode,"","",valid.Source==null?"":valid.Source.ToString()});
            }
            using(var check=new ServiceData(dest,DataProtectionScope.LocalMachine)){}
        }
        public void Dispose(){if(Pair!=null && Pair.Identity!=null)Pair.Identity.Dispose();}
    }

    internal sealed class RelayWindowsService : ServiceBase
    {
        private readonly object sync=new object();
        private ServiceData data;
        private RdpSession active;
        private Timer retry;
        internal RelayWindowsService()
        {
            ServiceName=ServiceSetup.Name;
            CanStop=true;
            CanShutdown=true;
            AutoLog=false;
        }
        protected override void OnStart(string[] args)
        {
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            lock(sync)
            {
                try
                {
                    data=new ServiceData(ServiceSetup.Config,DataProtectionScope.LocalMachine);
                    if(!StartListener())retry=new Timer(Retry,null,3000,5000);
                }
                catch(Exception e)
                {
                    ExitCode=e is SocketException?((SocketException)e).ErrorCode:13;
                    Release();
                    throw;
                }
            }
        }
        private bool StartListener()
        {
            try
            {
#if CHECKS
                active=new RdpSession(data.Pair,null,t=>{},new IPEndPoint(IPAddress.Loopback,0),data.Users,
                    (ip,mac)=>{throw new InvalidOperationException();},data.Devices);
#else
                active=new RdpSession(data.Pair,data.Source,t=>{},data.Users,data.Devices);
#endif
                return true;
            }
            catch(SocketException ex)
            {
                if(ex.SocketErrorCode==SocketError.AddressNotAvailable)return false;
                throw;
            }
        }
        private void Retry(object ignored)
        {
            bool failed=false;
            lock(sync)
            {
                if(data==null || active!=null)return;
                try
                {
                    if(StartListener()){retry.Dispose();retry=null;}
                }
                catch(Exception){ExitCode=1064;failed=true;}
            }
            if(failed)Stop();
        }
        private void Release()
        {
            if(retry!=null){retry.Dispose();retry=null;}
            if(active!=null){active.Dispose();active=null;}
            if(data!=null){data.Dispose();data=null;}
        }
        protected override void OnStop(){lock(sync)Release();}
        protected override void OnShutdown(){OnStop();}
    }

    internal enum ServiceState {Absent,Stopped,Running,Changing,Foreign,Inaccessible}
    internal static class ServiceSetup
    {
#if CHECKS
        internal const string Name="RdpDeskRelayTest4131";
#else
        internal const string Name="RdpDeskRelay";
#endif
        internal static string Folder {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Name);}}
        internal static string Config {get{return Path.Combine(Folder,"service.dat");}}
        internal static string Image {get{return Path.Combine(Folder,"RdpRelay.exe");}}
        private static string Command {get{return "\""+Image+"\" --service";}}
        private static string ServiceKey {get{return @"SYSTEM\CurrentControlSet\Services\"+Name;}}
        internal static string UserId {get{using(var id=WindowsIdentity.GetCurrent())return id.User.Value;}}
        internal static string Profile {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"RdpDesk","relay2.dat");}}
        private static readonly TimeSpan Timeout=TimeSpan.FromSeconds(25);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr OpenSCManager(string machine,string db,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr CreateService(IntPtr manager,string name,string display,uint access,uint type,uint start,
            uint error,string image,string group,IntPtr tag,string dependencies,string account,string password);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,string image,string group,
            IntPtr tag,string dependencies,string account,string password,string display);
        [DllImport("advapi32.dll",SetLastError=true)]
        private static extern bool DeleteService(IntPtr service);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        internal static ServiceState State()
        {
            try
            {
                using(var key=Registry.LocalMachine.OpenSubKey(ServiceKey))
                {
                    if(key==null)return ServiceState.Absent;
                    if(!string.Equals(key.GetValue("ImagePath") as string,Command,StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(key.GetValue("ObjectName") as string,@"NT SERVICE\"+Name,StringComparison.OrdinalIgnoreCase))
                        return ServiceState.Foreign;
                    if(!string.Equals(key.GetValue("RdpDeskOwner") as string,UserId,StringComparison.Ordinal))
                        return ServiceState.Inaccessible;
                }
                using(var sc=new ServiceController(Name))
                {
                    var state=sc.Status;
                    if(state==ServiceControllerStatus.Running)return ServiceState.Running;
                    if(state==ServiceControllerStatus.Stopped)return ServiceState.Stopped;
                    return ServiceState.Changing;
                }
            }
            catch(Exception){return ServiceState.Inaccessible;}
        }
        private static void Register(string action)
        {
            bool create=action=="install",delete=action=="remove";
            IntPtr scm=OpenSCManager(null,null,create?3u:1u);
            if(scm==IntPtr.Zero)throw new Win32Exception();
            IntPtr service=IntPtr.Zero;
            try
            {
                service=create?CreateService(scm,Name,Name,2,16,3,1,Command,null,IntPtr.Zero,null,@"NT SERVICE\"+Name,null):
                    OpenService(scm,Name,delete?0x10000u:2u);
                if(service==IntPtr.Zero)throw new Win32Exception();
                if(delete){if(!DeleteService(service))throw new Win32Exception();}
                else if(!create && !ChangeServiceConfig(service,uint.MaxValue,action=="auto"?2u:3u,uint.MaxValue,
                    null,null,IntPtr.Zero,null,null,null,null))throw new Win32Exception();
            }
            finally
            {
                if(service!=IntPtr.Zero)CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }
        private static void SecureFolder()
        {
            var acl=new DirectorySecurity();
            acl.SetAccessRuleProtection(true,false);
            var flags=InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit;
            foreach(var type in new[]{WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinAdministratorsSid})
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(type,null),FileSystemRights.FullControl,
                    flags,PropagationFlags.None,AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(new NTAccount("NT SERVICE",Name),FileSystemRights.ReadAndExecute,
                flags,PropagationFlags.None,AccessControlType.Allow));
            Directory.SetAccessControl(Folder,acl);
        }
        private static void CleanFiles()
        {
            if(!Directory.Exists(Folder))return;
            if((File.GetAttributes(Folder)&FileAttributes.ReparsePoint)!=0)throw new IOException();
            foreach(var suffix in new[]{".settings",".users",".devices",""})File.Delete(Config+suffix);
            for(int i=0;;i++)
            {
                try {File.Delete(Image);break;}
                catch(IOException){if(i>=20)throw;Thread.Sleep(150);}
            }
            if(Directory.GetFileSystemEntries(Folder).Length==0)Directory.Delete(Folder,false);
        }
        private static void Halt()
        {
            using(var sc=new ServiceController(Name))
            {
                if(sc.Status!=ServiceControllerStatus.Stopped)
                {
                    if(sc.Status!=ServiceControllerStatus.StopPending)sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped,Timeout);
                }
            }
        }
        internal static void Execute(string action,string profile)
        {
            var state=State();
            bool create=action=="install";
            if(create)
            {
                if(state!=ServiceState.Absent || Directory.Exists(Folder))throw new Win32Exception(183);
                using(var ready=new ServiceData(profile,DataProtectionScope.CurrentUser)){}
                Directory.CreateDirectory(Folder);
                bool registered=false;
                try
                {
                    Register("install");
                    registered=true;
                    using(var key=Registry.LocalMachine.OpenSubKey(ServiceKey,true))key.SetValue("RdpDeskOwner",UserId);
                    SecureFolder();
                    File.Copy(Assembly.GetExecutingAssembly().Location,Image,false);
                    Start(profile);
                }
                catch
                {
                    if(registered){Halt();Register("remove");}
                    CleanFiles();
                    throw;
                }
                return;
            }
            if(state!=ServiceState.Running && state!=ServiceState.Stopped)throw new Win32Exception(1060);
            if((File.GetAttributes(Folder)&FileAttributes.ReparsePoint)!=0)throw new IOException();
            if(action=="remove")
            {
                Halt();
                Register("remove");
                CleanFiles();
            }
            else if(action=="stop")
            {
                Register("manual");
                Halt();
                File.Delete(Config+".settings");
            }
            else if(action=="start" && state==ServiceState.Stopped)Start(profile);
            else throw new ArgumentException();
        }
        private static void Start(string profile)
        {
            ServiceData.Publish(profile,Config);
            using(var sc=new ServiceController(Name))
            {
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running,Timeout);
            }
            Register("auto");
        }
        internal static int CommandLine(string[] args)
        {
            if(args.Length==1 && args[0]=="--service")
            {
                if(Environment.UserInteractive)return 87;
                ServiceBase.Run(new RelayWindowsService());
                return 0;
            }
            if(args.Length!=3 || args[0]!="--manage" || args[2]!=UserId)return 5;
            try {Execute(args[1],Profile);return 0;}
            catch(Exception ex)
            {
                var cause=ex.GetBaseException() as Win32Exception;
                if(cause!=null)return cause.NativeErrorCode;
                if(ex is UnauthorizedAccessException)return 5;
                if(ex is System.ServiceProcess.TimeoutException)return 1053;
                return 13;
            }
        }
    }
}
