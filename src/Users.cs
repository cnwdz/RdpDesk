using System;
using System.IO;
using System.Net;
using System.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Diagnostics;

namespace RdpDesk
{
    internal sealed class AccessRequest
    {
        internal readonly string Name,Secret,Ip;
        internal readonly bool WakeOnly;
        internal static string ParseName(string value)
        {
            value=value.Trim();
            if(!Regex.IsMatch(value,@"\A[\p{L}\p{N}_.@-]{1,48}\z"))
                throw new FormatException(Ui.T("账号可用中英文、数字、点、下划线、@ 和短横线，最多 48 个字符。"));
            return value;
        }
        internal static string ParseIp(string value)
        {
            IPAddress ip;
            value=(value??"").Trim();
            if(value=="")throw new FormatException(Ui.T("请填写目标电脑的内网 IPv4 地址。"));
            if(!IPAddress.TryParse(value,out ip) || !Site.IsPrivateTarget(ip) || ip.ToString()!=value)
                throw new FormatException(Ui.T("请填写中继能够访问的目标电脑内网 IPv4 地址（10/8、172.16/12 或 192.168/16）。"));
            return value;
        }
        internal static string ParseMac(string value)
        {
            value=value.Trim().ToUpperInvariant();
            if(value=="") return "";
            if(!Regex.IsMatch(value,@"\A(?:[0-9A-F]{12}|[0-9A-F]{2}([: -])[0-9A-F]{2}(?:\1[0-9A-F]{2}){4}|[0-9A-F]{4}(?:\.[0-9A-F]{4}){2})\z"))
                throw new FormatException(Ui.T("请填写有效的有线网卡 MAC，或留空仅连接。"));
            string hex=Regex.Replace(value,@"[^0-9A-F]","");
            if(hex=="000000000000" || (Convert.ToByte(hex.Substring(0,2),16)&1)!=0)
                throw new FormatException(Ui.T("不能使用全零或组播 MAC 地址。"));
            return string.Join("-",Enumerable.Range(0,6).Select(i=>hex.Substring(i*2,2)));
        }
        internal AccessRequest(string name,string secret,string ip,bool wakeOnly=false)
        {
            WakeOnly=wakeOnly;
            Name=ParseName(name);
            if(secret.Length<1 || secret.Length>128) throw new FormatException(Ui.T("请填写中继密码。"));
            Secret=secret;
            Ip=ParseIp(ip);
        }
        internal void Send(Stream stream)
        {
            foreach(string s in new[]{Name,Secret,Ip,WakeOnly?"wake4":""})
            {
                var bytes=Encoding.UTF8.GetBytes(s);
                try
                {
                    stream.WriteByte((byte)(bytes.Length>>8));
                    stream.WriteByte((byte)bytes.Length);
                    if(bytes.Length!=0)stream.Write(bytes,0,bytes.Length);
                }
                finally { Array.Clear(bytes,0,bytes.Length); }
            }
        }
        private static string Field(Stream stream,int limit)
        {
            var size=Pairing.Read(stream,2);
            int len=256*size[0]+size[1];
            if(len>limit) throw new FormatException();
            var data=Pairing.Read(stream,len);
            try {return Encoding.UTF8.GetString(data);}
            finally {Array.Clear(data,0,data.Length);}
        }
        internal static AccessRequest ReadFrom(Stream stream)
        {
            string name=Field(stream,192),secret=Field(stream,512),ip=Field(stream,15);
            string action=Field(stream,17);
            if(action!="" && action!="wake4")throw new FormatException();
            return new AccessRequest(name,secret,ip,action=="wake4");
        }
    }

    internal sealed class Account
    {
        public string Name {get;private set;}
        public bool Enabled {get;private set;}
        public int Minutes {get;private set;}
        public DateTime End {get;private set;}
        internal readonly byte[] Salt,Hash;
        internal const string Managed="设备";
        internal readonly Dictionary<string,string> Allowed=new Dictionary<string,string>();
        public string Summary { get { return (!Enabled?Ui.T("已停用"):End<=DateTime.UtcNow?Ui.T("已到期"):Ui.T("可用"))+"  ·  "+Allowed.Count+Ui.T(" 台电脑"); } }
        public string EndText {get {return End==DateTime.MaxValue?"":End.ToLocalTime().ToString("yyyy-MM-dd HH:mm");}}
        public string Rules {get {return FormatRules(Managed);}}
        internal string FormatRules(string marker)
        {
            return string.Join(Environment.NewLine,Allowed.Select(e=>e.Key+(e.Value==""?"":"    "+(e.Value==Managed?marker:e.Value))));
        }
        internal Account(string name,bool enabled,int minutes,DateTime end,string rules,byte[] salt,byte[] hash)
        {
            Name=AccessRequest.ParseName(name);
            Enabled=enabled;
            End=end;
            Minutes=minutes;
            if(minutes<0 || minutes>525600) throw new FormatException(Ui.T("单次时长请填 0 到 525600 分钟。"));
            foreach(string line in rules.Split(new[]{'\n','\r',',','，',';','；'},StringSplitOptions.RemoveEmptyEntries))
            {
                if(line.Trim()=="") continue;
                string[] cols=Regex.Split(line.Trim(),@"\s+",RegexOptions.None);
                if(cols.Length>2) throw new FormatException(Ui.T("每行一个 IP，空格后可加 MAC 或「设备」。"));
                string ip=AccessRequest.ParseIp(cols[0]);
                if(Allowed.ContainsKey(ip)) throw new FormatException(Ui.T("重复的授权 IP ")+ip);
                Allowed.Add(ip,cols.Length==2 && (cols[1]==Managed || cols[1]=="裝置" || cols[1].Equals("Device",StringComparison.OrdinalIgnoreCase)) ? Managed : AccessRequest.ParseMac(cols.Length==2?cols[1]:""));
            }
            if(Allowed.Count==0) throw new FormatException(Ui.T("请至少填写一个允许访问的电脑 IP。"));
            Salt=salt;
            Hash=hash;
        }
    }

    internal sealed class Users
    {
        private readonly object gate=new object();
        private readonly string path;
        private readonly Dictionary<string,Account> accounts=new Dictionary<string,Account>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,Queue<DateTime>> limits=new Dictionary<string,Queue<DateTime>>(StringComparer.OrdinalIgnoreCase);
        private static readonly byte[] dummySalt=new byte[16];
        private readonly Func<DateTime> now;
        internal Users(string path,Func<DateTime> clock=null,DataProtectionScope scope=DataProtectionScope.CurrentUser)
        {
            this.path=path;
            now=clock??(()=>DateTime.UtcNow);
            if(!File.Exists(path))return;
            var data=ProtectedData.Unprotect(File.ReadAllBytes(path),null,scope);
            using(var r=new BinaryReader(new MemoryStream(data)))
            {
                if(r.ReadString()!="Users3")throw new InvalidDataException();
                int n=r.ReadInt32();
                if(n<0 || n>10000)throw new InvalidDataException();
                for(int i=0;i<n;i++)
                {
                    var a=new Account(r.ReadString(),r.ReadBoolean(),r.ReadInt32(),new DateTime(r.ReadInt64(),DateTimeKind.Utc),r.ReadString(),r.ReadBytes(16),r.ReadBytes(32));
                    if(a.Hash.Length!=32)throw new InvalidDataException();
                    accounts.Add(a.Name,a);
                }
            }
        }
        internal List<Account> List()
        {
            lock(gate)return accounts.Values.OrderBy(a=>a.Name).ToList();
        }
        private const int Rounds=600000;
        private static byte[] Derive(string secret,byte[] salt)
        {
            using(var kdf=new Rfc2898DeriveBytes(secret,salt,Rounds,HashAlgorithmName.SHA256))return kdf.GetBytes(32);
        }
        internal void Save(Account current,string name,string secret,bool enabled,int minutes,DateTime end,string rules)
        {
            name=AccessRequest.ParseName(name);
            if(current==null || secret.Length>0)
            {
                if(secret.Length<10 || secret.Length>128 || string.IsNullOrWhiteSpace(secret))throw new FormatException(Ui.T("请设置 10 到 128 个字符的中继密码。"));
            }
            byte[] salt=new byte[16];
            if(secret.Length>0)using(var rng=RandomNumberGenerator.Create())rng.GetBytes(salt);
            var next=new Account(name,enabled,minutes,end,rules,secret.Length>0?salt:current.Salt,
                secret.Length>0?Derive(secret,salt):current.Hash);
            Change(current,next);
        }
        internal void Change(Account current,Account next)
        {
            lock(gate)
            {
                Account other;
                if(current!=null && (!accounts.TryGetValue(current.Name,out other) || other!=current))
                    throw new FormatException(Ui.T("用户已更改，请重新选择。"));
                if(next!=null && accounts.TryGetValue(next.Name,out other) && other!=current)
                    throw new FormatException(Ui.T("该账号已存在。"));
                var entries=accounts.Values.Where(a=>a!=current).ToList();
                if(next!=null) entries.Add(next);
                using(var memory=new MemoryStream())
                using(var writer=new BinaryWriter(memory))
                {
                    writer.Write("Users3");writer.Write(entries.Count);
                    foreach(var a in entries)
                    {
                        writer.Write(a.Name);writer.Write(a.Enabled);writer.Write(a.Minutes);writer.Write(a.End.Ticks);
                        writer.Write(a.Rules);writer.Write(a.Salt);writer.Write(a.Hash);
                    }
                    writer.Flush();
                    byte[] blob=ProtectedData.Protect(memory.ToArray(),null,DataProtectionScope.CurrentUser);
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    var tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
                    try
                    {
                        File.WriteAllBytes(tmp,blob);
                        if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);
                    }
                    finally {if(File.Exists(tmp))File.Delete(tmp);}
                }
                if(current!=null){accounts.Remove(current.Name);limits.Remove(current.Name);}
                if(next!=null)accounts.Add(next.Name,next);
            }
        }
        internal bool Active(Account user,DateTime started)
        {
            lock(gate)
            {
                Account present;
                DateTime stamp=now();
                return accounts.TryGetValue(user.Name,out present) && present==user && user.Enabled && user.End>stamp
                    && (user.Minutes==0 || stamp-started<TimeSpan.FromMinutes(user.Minutes));
            }
        }
        internal DateTime UtcNow {get{return now();}}
        internal Phase Permit(AccessRequest request,IPAddress relay,out Account user)
        {
            Queue<DateTime> queue;
            lock(gate)
            {
                accounts.TryGetValue(request.Name,out user);
                string id=user==null?"?":user.Name;
                if(!limits.TryGetValue(id,out queue))limits[id]=queue=new Queue<DateTime>();
                while(queue.Count>0 && now()-queue.Peek()>TimeSpan.FromMinutes(1))queue.Dequeue();
                if(queue.Count>=5)return Phase.Limited;
                queue.Enqueue(now());
            }
            byte[] derived=Derive(request.Secret,user==null?dummySalt:user.Salt);
            int diff=0;
            if(user!=null)for(int i=0;i<32;i++)diff|=user.Hash[i]^derived[i];
            if(user==null || diff!=0 || !user.Enabled)return Phase.Denied;
            lock(gate) queue.Clear();
            if(!Active(user,now()))return Phase.Expired;
            if(!user.Allowed.ContainsKey(request.Ip) || Site.IsRelayItself(request.Ip,relay))return Phase.Forbidden;
            return Phase.Ready;
        }
    }
}
