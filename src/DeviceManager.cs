using System;
using System.IO;
using System.Net;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

namespace RdpDesk
{
    internal sealed class DeviceManager
    {
        internal readonly Window Window;
        private readonly Devices store;
        private readonly Users users;
        private readonly IPAddress local;
        private readonly ListBox items;
        private readonly ComboBox kind;
        private readonly TextBox ip,host,id,user,mac,pin;
        private readonly PasswordBox password;
        private Device selected;
        private CancellationTokenSource test;
        private bool closed;
        private T Get<T>(string name) where T:class {return (T)Window.FindName(name);}
        private DeviceKind Type {get{return (DeviceKind)kind.SelectedIndex;}}
        internal DeviceManager(Devices store,Users users,IPAddress local)
        {
            this.store=store;
            this.users=users;
            this.local=local;
            using(var file=Assembly.GetExecutingAssembly().GetManifestResourceStream("Devices.xaml"))
                Window=(Window)XamlReader.Load(file);
            Ui.Apply(Window);
            Window.MaxHeight=SystemParameters.WorkArea.Height;
            items=Get<ListBox>("Items");
            kind=Get<ComboBox>("Kind");
            ip=Get<TextBox>("Ip");host=Get<TextBox>("Host");id=Get<TextBox>("Identifier");
            user=Get<TextBox>("User");mac=Get<TextBox>("Mac");pin=Get<TextBox>("Pin");
            password=Get<PasswordBox>("Secret");
            items.SelectionChanged+=delegate {Edit(items.SelectedItem as Device);};
            kind.SelectionChanged+=delegate {password.Clear();user.Clear();host.Clear();pin.Clear();id.Clear();mac.Clear();Layout();};
            Get<Button>("New").Click+=delegate {items.SelectedIndex=-1;Edit(null);ip.Focus();};
            Get<Button>("Save").Click+=delegate {Change(false);};
            Get<Button>("Delete").Click+=delegate {Change(true);};
            Get<Button>("HostTest").Click+=async delegate {
                if(test!=null)test.Cancel();
                else await TestHost();
            };
            Window.Closed+=delegate{closed=true;if(test!=null)test.Cancel();};
            Reload(null);
        }
        private async Task TestHost()
        {
            Device d=selected;
            if(d==null || d.Kind!=DeviceKind.HyperV){Note(Ui.T("请先保存 Hyper-V 设备，再测试宿主机。"),true);return;}
            if(local==null){Note(Ui.T("未找到适用的内网网卡，请检查中继连接。"),true);return;}
            if((host.Text.Trim()==""?".":host.Text.Trim())!=d.Host || mac.Text.Trim()!=d.Mac)
            {Note(Ui.T("宿主机地址或 MAC 已更改，请先保存设备。"),true);return;}
            if(d.Host=="." || d.Host==local.ToString()){Note(WakePlan.Status(Phase.HvLocal),true);return;}
            if(d.Mac==""){Note(WakePlan.Status(Phase.HvNoMac),true);return;}
            using(var op=new CancellationTokenSource())
            {
                var button=Get<Button>("HostTest");
                var plan=new WakePlan(local,new IPEndPoint(IPAddress.Parse(d.Ip),3389),Account.Managed);
                test=op;
                items.IsEnabled=Get<ScrollViewer>("Editor").IsEnabled=Get<Button>("Save").IsEnabled=
                    Get<Button>("New").IsEnabled=Get<Button>("Delete").IsEnabled=false;
                button.Content=Ui.T("取消测试");
                bool sent=false;
                Action<Phase> progress=p=>Window.Dispatcher.BeginInvoke(new Action(()=>{
                    if(closed || test!=op)return;
                    if(p==Phase.HostWaiting)
                        Note(Ui.T("已向 ")+d.Mac+Ui.T(" 发送唤醒包，正在等待 ")+d.Host+Ui.T(" 的 TCP 135 响应。最长 5 分钟。"));
                    else Note(Ui.T("正在检查宿主机 ")+d.Host+Ui.T(" 的 TCP 135…"));
                }));
                try
                {
                    Phase outcome=await Task.Run(()=>plan.WakeHyperVHost(d,false,progress,()=>op.IsCancellationRequested,out sent));
                    if(closed)return;
                    if(op.IsCancellationRequested || outcome==Phase.Stopped)Note(Ui.T("已取消测试。已发送的唤醒包仍可能使宿主机开机。"));
                    else if(outcome==Phase.HostReady)
                        Note(d.Host+(sent?Ui.T(" 已在发送唤醒包后响应 TCP 135。"):Ui.T(" 的 TCP 135 已响应，本次没有发送唤醒包。"))+Ui.T("测试未调用虚拟机开机命令。"));
                    else Note(WakePlan.Status(outcome),true);
                }
                catch(System.Net.Sockets.SocketException){if(!closed)Note(Ui.T("检查网络连接失败，请确认中继网卡仍在线。"),true);}
                finally
                {
                    test=null;
                    button.Content=Ui.T("测试宿主机唤醒");
                    items.IsEnabled=Get<ScrollViewer>("Editor").IsEnabled=Get<Button>("Save").IsEnabled=
                        Get<Button>("New").IsEnabled=Get<Button>("Delete").IsEnabled=true;
                }
            }
        }
        private void Note(string text,bool error=false)
        {
            var note=Get<TextBlock>("Notice");
            note.Text=text;
            note.Foreground=error?Brushes.Firebrick:Brushes.DarkSlateGray;
        }
        private void Reload(string target)
        {
            var list=store.List();
            items.ItemsSource=list;
            items.SelectedItem=list.FirstOrDefault(d=>d.Ip==target)??list.FirstOrDefault();
            if(list.Count==0)Edit(null);
        }
        private void Layout()
        {
            bool guest=Type!=DeviceKind.EsxiHost,hyper=Type==DeviceKind.HyperV;
            Get<FrameworkElement>("VmFields").Visibility=guest?Visibility.Visible:Visibility.Collapsed;
            Get<FrameworkElement>("PinFields").Visibility=Type==DeviceKind.EsxiVm?Visibility.Visible:Visibility.Collapsed;
            Get<Button>("HostTest").Visibility=hyper?Visibility.Visible:Visibility.Collapsed;
            Get<Button>("HostTest").IsEnabled=hyper && selected!=null;
            Get<TextBlock>("IpTitle").Text=guest?Ui.T("虚拟机 IP（控制端填写）"):Ui.T("ESXi 管理 IP（控制端填写）");
            Get<TextBlock>("HostTitle").Text=hyper?Ui.T("Hyper-V 宿主机 IP 或名称（本机留空）"):Ui.T("ESXi 宿主机 IP 或名称");
            Get<TextBlock>("IdTitle").Text=hyper?Ui.T("虚拟机 ID（Get-VM 的 VMId）"):Ui.T("虚拟机 BIOS UUID（config.uuid）");
            Get<TextBlock>("Guide").Text=hyper?
                Ui.T("要在关机后唤醒宿主机，请把中继放在同一局域网的另一台常开电脑上。填写宿主机 IP 和物理网卡 MAC，保存后可单独测试唤醒。"):
                guest?Ui.T("通过 ESXi 的 HTTPS 接口按 BIOS UUID 查找虚拟机。账号需有查看与开机权限。自签名证书请填写已核实的指纹。"):
                Ui.T("请在 ESXi 物理主机的固件和有线网卡中启用网络唤醒。控制端选择「仅唤醒」，中继将等待管理端口 443 响应。");
            Get<TextBlock>("MacTitle").Text=hyper?Ui.T("宿主机物理网卡 MAC（关机唤醒必填）"):guest?Ui.T("宿主机物理网卡 MAC（可选）"):Ui.T("ESXi 主机物理网卡 MAC");
            Get<TextBlock>("MacHint").Text=hyper?Ui.T("只填接入该局域网的物理有线网卡 MAC。留空时仅支持已开机的宿主机。"):guest?Ui.T("填写后可先唤醒物理宿主机，宿主机地址须为同网段 IP。请勿填写虚拟网卡 MAC。"):Ui.T("中继与物理网卡应位于同一广播域。格式为 XX-XX-XX-XX-XX-XX。");
        }
        private void Edit(Device d)
        {
            selected=d;
            kind.SelectedIndex=d==null?0:(int)d.Kind;
            kind.IsEnabled=d==null;
            ip.IsReadOnly=d!=null;
            Get<Button>("Delete").IsEnabled=d!=null;
            Get<TextBlock>("Title").Text=d==null?Ui.T("新增设备"):Ui.T("编辑设备");
            Get<TextBlock>("PassTitle").Text=d!=null && d.Secret!=""?Ui.T("密码（留空保留原密码）"):Ui.T("宿主机密码");
            ip.Text=d==null?"":d.Ip;
            host.Text=d==null || d.Host=="."?"":d.Host;
            id.Text=d==null?"":d.Id;
            user.Text=d==null?"":d.User;
            mac.Text=d==null?"":d.Mac;
            pin.Text=d==null?"":d.Pin;
            password.Clear();
            Layout();
            Note(d==null?Ui.T("保存后，在「管理用户」中选择设备并授权。"):Ui.T("修改会影响已授权用户并断开此设备的连接。更换宿主机或账号时请重新输入密码。"));
            if(d!=null && d.Kind==DeviceKind.HyperV)
            {
                if(d.Mac=="")Note(Ui.T("当前未设置物理网卡 MAC。宿主机关机后无法唤醒。"),true);
                else if(!Assigned(d.Ip))Note(Ui.T("此虚拟机尚未授权。请在「管理用户」选择设备，点击「授权唤醒」并保存用户。"),true);
            }
        }
        private bool Assigned(string target)
        {
            return users.List().Any(a=>a.Allowed.ContainsKey(target) && a.Allowed[target]==Account.Managed);
        }
        private void Change(bool delete)
        {
            try
            {
                Device next=null;
                if(delete)
                {
                    if(selected==null)return;
                    if(Assigned(selected.Ip))throw new FormatException(Ui.T("请先在「管理用户」中移除此 IP 的设备授权，再删除设备。"));
                    if(MessageBox.Show(Window,Ui.T("删除 ")+selected.Ip+Ui.T(" 的唤醒配置？"),Ui.T("删除设备"),MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
                }
                else
                {
                    string secret=password.Password;
                    if(selected!=null && secret=="" && user.Text.Trim()!="" && user.Text.Trim()==selected.User &&
                        host.Text.Trim()==selected.Host && pin.Text.Trim()==selected.Pin)secret=selected.Secret;
                    next=new Device(ip.Text,Type,host.Text,id.Text,user.Text,secret,mac.Text,pin.Text);
                    if(local!=null && next.Ip==local.ToString())throw new FormatException(Ui.T("目标不能是中继电脑本身。"));
                    if(next.Kind==DeviceKind.HyperV && next.Mac!="" && local!=null && next.Host==local.ToString())
                        throw new FormatException(WakePlan.Status(Phase.HvLocal));
                    if(Assigned(next.Ip) && (selected==null || selected.Id!=next.Id || selected.Host!=next.Host || selected.Mac!=next.Mac))
                        throw new FormatException(Ui.T("该 IP 已获设备授权。请先移除相关用户的设备授权，再变更设备标识或主机。"));
                }
                store.Change(selected,next);
                Reload(delete?null:next.Ip);
                if(!delete && next.Kind==DeviceKind.HyperV && next.Mac=="")
                    Note(Ui.T("已保存。此配置只能管理已开机的宿主机。要从关机状态唤醒，请设置宿主机 IP 与物理网卡 MAC。"));
                else Note(delete?Ui.T("已删除设备。"):Ui.T("已保存 ")+next.Ip+Ui.T("。请在「管理用户」中选择设备，点击「授权唤醒」并保存用户。"));
            }
            catch(FormatException ex){Note(ex.Message,true);}
            catch(CryptographicException){Note(Ui.T("Windows 无法加密设备信息。"),true);}
            catch(IOException){Note(Ui.T("无法写入设备配置，请检查磁盘和目录权限。"),true);}
            catch(UnauthorizedAccessException){Note(Ui.T("当前 Windows 账号无权保存设备。"),true);}
        }
    }
}
