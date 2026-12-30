using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace RdpDesk
{
    // Keep this separate from transport settings. A different relay identity
    // cannot unlock a saved login, even if it is assigned the same address.
    internal sealed class SavedLogin
    {
        private readonly string path;
        internal SavedLogin(string basePath) { path=basePath+".login"; }

        private static byte[] Context(Pairing pair)
        {
            using(var hash=SHA256.Create())
                return hash.ComputeHash(Encoding.UTF8.GetBytes("RdpDesk:login:v1|"+pair.Code));
        }

        internal void Save(Pairing pair,AccessRequest accepted)
        {
            var plain=Encoding.UTF8.GetBytes(accepted.Name+"\n"+accepted.Secret);
            try
            {
                var encrypted=ProtectedData.Protect(plain,Context(pair),DataProtectionScope.CurrentUser);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                var tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
                try
                {
                    File.WriteAllBytes(tmp,encrypted);
                    if(File.Exists(path)) File.Replace(tmp,path,null);
                    else File.Move(tmp,path);
                }
                finally { if(File.Exists(tmp)) File.Delete(tmp); }
            }
            finally {Array.Clear(plain,0,plain.Length);}
        }

        internal bool Read(Pairing pair,out string user,out string password)
        {
            user=password="";
            if(pair==null || !File.Exists(path))return false;
            var data=ProtectedData.Unprotect(File.ReadAllBytes(path),Context(pair),DataProtectionScope.CurrentUser);
            try
            {
                int split=Array.IndexOf(data,(byte)10);
                if(split<1 || split>=data.Length-1) return false;
                user=Encoding.UTF8.GetString(data,0,split);
                password=Encoding.UTF8.GetString(data,split+1,data.Length-split-1);
                return true;
            }
            finally {Array.Clear(data,0,data.Length);}
        }

        internal void Forget()
        {
            if(Directory.Exists(Path.GetDirectoryName(path))) File.Delete(path);
        }
    }
}
