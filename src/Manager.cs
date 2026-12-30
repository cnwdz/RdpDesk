using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace RdpDesk
{
    internal sealed class Manager
    {
        internal readonly Window Window;
        private readonly Users users;
        private readonly Devices devices;
        private readonly ListBox items;
        private readonly TextBox name,end,minutes,rules;
        private readonly CheckBox enabled;
        private readonly PasswordBox pass;
        private readonly TextBlock note;
        private Account selected;
        private bool saving;
        private T Find<T>(string n) where T:class {return (T)Window.FindName(n);}
        internal Manager(Users users,Devices devices=null)
        {
            this.users=users;
            this.devices=devices;
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Users.xaml"))
                Window=(Window)XamlReader.Load(stream);
            Ui.Apply(Window);
            items=Find<ListBox>("Items");
            name=Find<TextBox>("Name");
            end=Find<TextBox>("End");
            minutes=Find<TextBox>("Minutes");
            rules=Find<TextBox>("Rules");
            var selector=Find<ComboBox>("DeviceList");
            selector.ItemsSource=devices==null?null:devices.List();
            var grant=Find<Button>("Grant");
            if(selector.Items.Count==0)
            {
                selector.ItemsSource=null;
                selector.Items.Add(Ui.T("请先在「唤醒设备」登记虚拟机或主机"));
                selector.DisplayMemberPath="";
                selector.IsEnabled=grant.IsEnabled=false;
            }
            selector.SelectedIndex=0;
            grant.Click+=delegate {
                var item=selector.SelectedItem as Device;
                if(item==null)return;
                var lines=rules.Text.Split(new[]{'\n','\r',',','，',';','；'},StringSplitOptions.RemoveEmptyEntries)
                    .Where(line=>!string.IsNullOrWhiteSpace(line)).ToList();
                int i=lines.FindIndex(line=>System.Text.RegularExpressions.Regex.Split(line.Trim(),@"\s+")[0]==item.Ip);
                string rule=item.Ip+"    "+Ui.T(Account.Managed);
                if(i<0)lines.Add(rule);else lines[i]=rule;
                rules.Text=string.Join(Environment.NewLine,lines);
                rules.ScrollToEnd();
                Message(Ui.T("已添加 ")+item.Display+Ui.T("，点击「保存用户」后生效。"));
            };
            enabled=Find<CheckBox>("Enabled");
            pass=Find<PasswordBox>("Secret");
            note=Find<TextBlock>("Notice");
            items.SelectionChanged+=delegate {Show(items.SelectedItem as Account);};
            Find<Button>("New").Click+=delegate {items.SelectedIndex=-1;Show(null);name.Focus();};
            Find<Button>("Delete").Click+=delegate {Delete();};
            Find<Button>("Save").Click+=async delegate {await Save();};
            Window.Closing+=(s,e)=>{if(saving)e.Cancel=true;};
            Reload(null);
        }
        private void Message(string text,bool error=false)
        {
            note.Text=text;
            note.Foreground=error?Brushes.Firebrick:Brushes.DarkSlateGray;
        }
        private void Reload(string id)
        {
            var list=users.List();
            items.ItemsSource=list;
            if(list.Count==0 || id=="") {items.SelectedIndex=-1;Show(null);return;}
            items.SelectedItem=list.FirstOrDefault(a=>a.Name==id)??list[0];
        }
        private void Show(Account a)
        {
            selected=a;
            Find<TextBlock>("Title").Text=a==null?Ui.T("新增用户"):Ui.T("编辑用户");
            Find<TextBlock>("PassTitle").Text=a==null?Ui.T("中继密码（至少 10 个字符）"):Ui.T("新密码（留空保留原密码）");
            Find<Button>("Delete").IsEnabled=a!=null;
            name.Text=a==null?"":a.Name;
            enabled.IsChecked=a==null||a.Enabled;
            pass.Clear();
            end.Text=a==null?"":a.EndText;
            minutes.Text=a==null?"0":a.Minutes.ToString();
            rules.Text=a==null?"":a.FormatRules(Ui.T(Account.Managed));
            Message(a==null?Ui.T("创建后，将账号和密码交给对应的使用者。"):Ui.T("保存修改会断开此用户的当前连接，其他账号不受影响。"));
            var mismatch=ConflictingHost(a);
            if(mismatch!=null)
            {
                var selector=Find<ComboBox>("DeviceList");
                selector.SelectedItem=selector.Items.OfType<Device>().FirstOrDefault(d=>d.Ip==mismatch.Ip);
                Message(RuleHint(mismatch),true);
            }
        }
        private Device ConflictingHost(Account a)
        {
            if(devices==null || a==null)return null;
            return devices.List().FirstOrDefault(d=>d.Kind==DeviceKind.HyperV && a.Allowed.ContainsKey(d.Ip) &&
                a.Allowed[d.Ip]!="" && a.Allowed[d.Ip]!=Account.Managed);
        }
        private static string RuleHint(Device d)
        {
            return d.Ip+Ui.T(" 是 Hyper-V 虚拟机，当前为普通电脑 MAC 规则。请选中该设备并点击「授权唤醒」，仅连接在线虚拟机可删去 MAC。");
        }
        internal async Task Save()
        {
            if(saving)return;
            try
            {
                DateTime expiry=DateTime.MaxValue;
                if(end.Text.Trim()!="")
                {
                    if(!DateTime.TryParseExact(end.Text.Trim(),"yyyy-MM-dd HH:mm",CultureInfo.InvariantCulture,DateTimeStyles.None,out expiry)
                        || TimeZoneInfo.Local.IsInvalidTime(expiry))throw new FormatException(Ui.T("到期格式示例  2027-12-31 18:00"));
                    expiry=expiry.ToUniversalTime();
                }
                int duration;
                if(!int.TryParse(minutes.Text.Trim(),out duration))throw new FormatException(Ui.T("请用整数填写单次时长。"));
                string id=name.Text.Trim(),password=pass.Password,allowed=rules.Text;
                var preview=new Account(id,enabled.IsChecked==true,duration,expiry,allowed,null,null);
                var mismatch=ConflictingHost(preview);
                if(mismatch!=null)throw new FormatException(RuleHint(mismatch));
                foreach(var item in preview.Allowed)
                    if(item.Value==Account.Managed && (devices==null || devices.Lookup(item.Key)==null))
                        throw new FormatException(Ui.T("请先在「唤醒设备」中登记 ")+item.Key+Ui.T("，或删除对应设备授权。"));
                bool active=enabled.IsChecked==true;
                var original=selected;
                saving=true;
                Window.IsEnabled=false;
                Message(Ui.T("正在保存…"));
                await Task.Run(()=>users.Save(original,id,password,active,duration,expiry,allowed));
                Reload(id);
                Message(Ui.T("已保存 ")+id+Ui.T(" 的权限。"));
            }
            catch(FormatException e) {Message(e.Message,true);}
            catch(IOException) {Message(Ui.T("无法保存用户，请检查目录权限和磁盘空间。"),true);}
            catch(UnauthorizedAccessException) {Message(Ui.T("当前 Windows 用户无法写入账号文件。"),true);}
            catch(CryptographicException) {Message(Ui.T("无法保存受保护的用户信息。"),true);}
            finally {Window.IsEnabled=true;saving=false;}
        }
        private void Delete()
        {
            if(selected==null || MessageBox.Show(Window,Ui.T("删除 ")+selected.Name+Ui.T(" 并断开该用户的连接？"),Ui.T("删除中继用户"),
                MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
            try {users.Change(selected,null);Reload(null);Message(Ui.T("已删除该用户。"));}
            catch(IOException) {Message(Ui.T("未能保存删除操作。"),true);}
            catch(UnauthorizedAccessException) {Message(Ui.T("当前 Windows 用户无权更新账号文件。"),true);}
            catch(CryptographicException) {Message(Ui.T("无法保存受保护的用户信息。"),true);}
            catch(FormatException e) {Message(e.Message,true);}
        }
    }
}
