using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

[assembly: AssemblyTitle("RdpDesk")]
[assembly: AssemblyVersion("4.15.0.0")]

namespace RdpDesk
{
    internal sealed partial class Desk
    {
        internal readonly Window Window;
        private readonly bool relay;
        private readonly string file;
        private readonly Func<bool,IPAddress> lookup;
        private readonly Func<List<LanInterface>> adapters;
        private readonly Func<IPAddress,IPAddress> routeTo;
        private IPAddress selectedAddress;
        private bool changingAdapters;
        private readonly TextBox peer,wan,external,target,username;
        private readonly PasswordBox password;
        private readonly CheckBox remember,allowReconnect,useGateway,rememberDesktop;
        private readonly HashSet<string> desktopTargets=new HashSet<string>();
        private bool refreshingDesktop;
        private readonly TextBox desktopUser;
        private readonly SavedLogin saved;
        private bool filling,filled;
        private readonly Users users;
        private readonly Devices devices;
        private readonly Button wake;
        private readonly FrameworkElement fields;
        private readonly RadioButton internet,vpn,lan;
        private bool Direct {get{return !relay && lan!=null && lan.IsChecked==true;}}
        private readonly FrameworkElement endpointRow,localRow;
        private int loginRevision;
        private bool closingAll;
        private bool Internet {get {return internet.IsChecked==true;}}
        private readonly TextBlock here,status;
        private readonly Button pairAction,go,reset;
        private readonly Border panel;
        private Pairing pair;
        private IPAddress local;
        private RdpSession server;
        private readonly Button probe;
        private bool checking;
        private bool closed;
        private int generation;
        internal sealed class DesktopJob
        {
            internal readonly CancellationTokenSource Cancel=new CancellationTokenSource();
            internal readonly DockPanel Row=new DockPanel{Margin=new Thickness(0,3,0,0)};
            internal readonly Button End=new Button{Width=88,Height=29,FontSize=12,Background=Brushes.White,Content=Ui.T("取消")};
            internal readonly TextBlock State=new TextBlock{FontSize=12,VerticalAlignment=VerticalAlignment.Center,
                TextTrimming=TextTrimming.CharacterEllipsis,Margin=new Thickness(7,0,6,0)};
            internal readonly string Ip;
            internal Process NativeWindow;
            internal DesktopJob(string ip)
            {
                Ip=ip;
                DockPanel.SetDock(End,Dock.Right);
                Row.Children.Add(End);
                Row.Children.Add(new TextBlock{Text=ip,Width=138,VerticalAlignment=VerticalAlignment.Center,
                    FontFamily=new FontFamily("Consolas"),FontSize=15,FontWeight=FontWeights.SemiBold});
                Row.Children.Add(State);
            }
            internal void Show(string text,bool ready=false)
            {
                State.Text=text;
                State.Foreground=ready?new SolidColorBrush(Color.FromRgb(9,103,86)):new SolidColorBrush(Color.FromRgb(44,78,116));
            }
            internal void Stop()
            {
                if(Cancel.IsCancellationRequested)return;
                End.IsEnabled=false;
                Show(Ui.T("正在结束…"));
                Cancel.Cancel();
            }
        }
        private readonly Dictionary<string,DesktopJob> jobs=new Dictionary<string,DesktopJob>();
        private bool Current(DesktopJob job)
        {
            DesktopJob current;
            return !closed && jobs.TryGetValue(job.Ip,out current) && current==job && !job.Cancel.IsCancellationRequested;
        }
        internal DesktopJob AddJob(string ip,bool wakeOnly)
        {
            var job=new DesktopJob(ip);
            jobs.Add(ip,job);
            job.Show(wakeOnly?Ui.T("准备唤醒"):Ui.T("正在验证中继"));
            job.End.Click+=delegate {
                if(job.NativeWindow!=null)RequestNativeClose(job);
                else job.Stop();
            };
            Get<StackPanel>("ActiveList").Children.Add(job.Row);
            UpdateView();
            return job;
        }
        internal void RemoveJob(DesktopJob job)
        {
            jobs.Remove(job.Ip);
            Get<StackPanel>("ActiveList").Children.Remove(job.Row);
            job.Cancel.Dispose();
            if(closed)return;
            UpdateView();
            if(closingAll && jobs.Count==0)Window.Dispatcher.BeginInvoke(new Action(Window.Close));
        }

        [STAThread]
        private static void Main(string[] args)
        {
#if RELAY
            if(args.Length!=0){Environment.ExitCode=ServiceSetup.CommandLine(args);return;}
            bool isRelay=true;
#else
            bool isRelay=false;
#endif
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            var app=new Application();
            try
            {
                string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"RdpDesk");
                var desk=new Desk(isRelay,Path.Combine(dir,isRelay?"relay2.dat":"control2.dat"),Site.Local,LanInterface.Available,LanInterface.RouteTo);
                app.Run(desk.Window);
            }
            catch(Exception ex)
            {
                MessageBox.Show(Ui.T("程序无法启动。")+ex.Message,Ui.T("远程桌面中继"),MessageBoxButton.OK,MessageBoxImage.Error);
            }
        }
        private T Get<T>(string name) where T:class {return (T)Window.FindName(name);}
        internal Desk(bool relay,string file,Func<bool,IPAddress> lookup,Func<List<LanInterface>> adapters=null,Func<IPAddress,IPAddress> routeTo=null)
        {
            this.relay=relay;
            this.file=file;
            Ui.Load(file+".lang");
            this.lookup=lookup;
            this.adapters=adapters??delegate {
                var address=lookup(true);
                var choices=new List<LanInterface>();
                if(address!=null)choices.Add(new LanInterface("Ethernet",address,null,true,false));
                return choices;
            };
            this.routeTo=routeTo;
            using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("Desk.xaml"))
                Window=(Window)XamlReader.Load(data);
            Ui.Apply(Window);
            pair=Pairing.Load(file);
            Window.MaxHeight=SystemParameters.WorkArea.Height;
            fields=Get<FrameworkElement>("Credentials");
            fields.Visibility=relay?Visibility.Collapsed:Visibility.Visible;
            Get<FrameworkElement>("ManageArea").Visibility=relay?Visibility.Visible:Visibility.Collapsed;
            target=Get<TextBox>("Target");
            remember=Get<CheckBox>("Remember");
            allowReconnect=Get<CheckBox>("AllowReconnect");
            desktopUser=Get<TextBox>("DesktopUser");
            useGateway=Get<CheckBox>("UseGateway");
            Get<Button>("GatewaySetup").Click+=delegate {ConfigureGateway();};
            rememberDesktop=Get<CheckBox>("RememberDesktop");
            target.TextChanged+=delegate {desktopUser.Clear();allowReconnect.IsChecked=false;RefreshDesktopOption();};
            useGateway.Checked+=delegate {RefreshDesktopOption();};
            useGateway.Unchecked+=delegate {RefreshDesktopOption();};
            rememberDesktop.Checked+=delegate {ChangeDesktopOption();};
            rememberDesktop.Unchecked+=delegate {ChangeDesktopOption();};
            Get<Button>("ManageCredentials").Click+=delegate {
                try
                {
                    using(Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"control.exe"),
                        "/name Microsoft.CredentialManager"){UseShellExecute=false})){}
                    Set(Ui.T("在「Windows 凭据」中查找 TERMSRV/目标IP，可编辑或删除远程桌面账号和密码。"));
                }
                catch(System.ComponentModel.Win32Exception){Set(Ui.T("请在控制面板中打开「凭据管理器」→「Windows 凭据」。"),true);}
            };
            saved=new SavedLogin(file);
            username=Get<TextBox>("Account");
            password=Get<PasswordBox>("Password");
            wake=Get<Button>("Wake");
            wake.Visibility=relay?Visibility.Collapsed:Visibility.Visible;
            wake.Click+=delegate {Connect(true);};
            if(relay)
            {
                devices=new Devices(file+".devices");
                Get<Button>("Devices").Click+=delegate {
                    var manager=new DeviceManager(devices,users,local);
                    manager.Window.Owner=Window;
                    manager.Window.ShowDialog();
                    UpdateView();
                };
                users=new Users(file+".users");
                Get<Button>("Manage").Click+=delegate {
                    var manager=new Manager(users,devices);
                    manager.Window.Owner=Window;
                    manager.Window.ShowDialog();
                    UpdateView();
                };
            }
            peer=Get<TextBox>("Peer");
            wan=Get<TextBox>("Wan");
            external=Get<TextBox>("External");
            internet=Get<RadioButton>("Internet");
            vpn=Get<RadioButton>("Vpn");
            lan=Get<RadioButton>("Lan");
            if(relay)
            {
                lan.Visibility=Visibility.Collapsed;
                Get<System.Windows.Controls.Primitives.UniformGrid>("Routes").Columns=2;
            }
            endpointRow=Get<FrameworkElement>("EndpointRow");
            localRow=Get<FrameworkElement>("LocalRow");
            here=Get<TextBlock>("Here");
            go=Get<Button>("Go");
            probe=Get<Button>("Probe");
            probe.Visibility=relay?Visibility.Collapsed:Visibility.Visible;
            probe.Click+=async delegate {await CheckConnection();};
            pairAction=Get<Button>("PairAction");
            reset=Get<Button>("Reset");
            status=Get<TextBlock>("Status");
            panel=Get<Border>("Panel");
            Window.Title=relay?Ui.T("远程桌面中继  ·  中继端 4.15"):Ui.T("远程桌面中继  ·  控制端 4.15");
            if(relay)
            {
                Get<TextBlock>("Heading").Text=Ui.T("远程桌面中继");
                Get<TextBlock>("Intro").Text=Ui.T("在能访问目标电脑的内网中运行");
                Get<TextBlock>("PeerLabel").Text=Ui.T("允许连接的控制端 VPN 地址");
                Get<TextBlock>("HereLabel").Text=Ui.T("本机内网地址");
                Get<TextBlock>("Hint").Text=Ui.T("TCP 45883   ·   关闭此窗口会断开连接。");
                peer.Text="";
                peer.IsReadOnly=false;
                pairAction.Content=Ui.T("复制配对码");
                go.Content=Ui.T("启动中继");
                reset.Content=Ui.T("重置配对");
            }
            var language=Get<ComboBox>("UiLanguage");
            language.SelectedIndex=Ui.Index;
            language.SelectionChanged+=delegate {
                if(language.SelectedIndex<0 || language.SelectedIndex==Ui.Index)return;
                int previous=Ui.Index;
                bool savedLanguage=Ui.Select(file+".lang",language.SelectedIndex);
                RefreshLanguage(previous);
                if(!savedLanguage)Set(Ui.T("无法保存语言选择，本次切换仅在关闭程序前有效。"),true);
            };
            bool useVpn=false,useLan=false;
            try
            {
                var setting=File.ReadAllLines(file+".settings");
                if(setting.Length>=4)
                {
                    useVpn=setting[0]=="vpn";
                    useLan=!relay && setting[0]=="lan";
                    wan.Text=setting[1];
                    external.Text=setting[2];
                    if(relay) peer.Text=setting[3];
                    if(!relay && setting.Length>=5)
                    {
                        target.Text=setting[4];
                    }
                }
            }
            catch(IOException) {}
            catch(UnauthorizedAccessException) {}

            (useLan?lan:useVpn?vpn:internet).IsChecked=true;
            // Keep the two source filters separate while switching connection modes.
            string wanSource=relay && !useVpn?peer.Text:"";
            string vpnSource=relay && useVpn?peer.Text:"";
            internet.Checked+=delegate{if(relay){vpnSource=peer.Text;peer.Text=wanSource;} Mode();};
            vpn.Checked+=delegate{if(relay){wanSource=peer.Text;peer.Text=vpnSource;} Mode();};
            lan.Checked+=delegate {Mode();};
            if(relay)
            {
                selectedAddress=pair==null?null:pair.Host;
                Get<DockPanel>("ListenerRow").Visibility=Visibility.Visible;
                Get<DockPanel>("AdapterRow").Visibility=Visibility.Visible;
                Get<ComboBox>("Adapter").SelectionChanged+=delegate {
                    if(changingAdapters)return;
                    var chosen=Get<ComboBox>("Adapter").SelectedItem as LanInterface;
                    if(chosen==null)return;
                    selectedAddress=chosen.Address;
                    ShowAddress(chosen.Address);
                    if(pair!=null && !pair.Host.Equals(chosen.Address))
                        Set(Ui.T("已选择新的中继地址。启动后请重新配对并核对网关映射。"));
                    else Set(Ui.T("已选择配对和唤醒网卡。"));
                };
                Get<Button>("RefreshAdapters").Click+=delegate {Mode();};
                InitServices();
            }
            Mode();
            Window.Closing+=delegate(object sender,System.ComponentModel.CancelEventArgs args){
                if(serviceBusy){args.Cancel=true;Set(Ui.T("请在服务操作结束后再关闭窗口。"),true);return;}
                if(jobs.Count==0)return;
                args.Cancel=true;
                if(closingAll)return;
                if(MessageBox.Show(Window,Ui.T("当前有 ")+jobs.Count+Ui.T(" 台电脑正在连接或唤醒。确定全部断开并退出？"),
                    Ui.T("退出控制端"),MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                if(jobs.Count==0){args.Cancel=false;return;}
                closingAll=true;
                Window.IsEnabled=false;
                foreach(var job in new List<DesktopJob>(jobs.Values))
                    if(job.NativeWindow!=null)RequestNativeClose(job);else job.Stop();
            };
            Window.Closed+=delegate {closed=true;if(servicePoll!=null)servicePoll.Stop();Stop();};
            go.Click+=delegate
            {
                if(relay)
                {
                    if(serviceState==ServiceState.Running)ManageService("stop");
                    else if(serviceState==ServiceState.Stopped)ManageService("start");
                    else if(serviceState==ServiceState.Absent && server==null)Start();
                    else Stop();
                }
                else Connect();
            };
            pairAction.Click+=delegate { PairAction(); };
            reset.Click+=delegate { Reset(); };
            UpdateView();
            if(!relay)
            {
                username.TextChanged+=delegate
                {
                    loginRevision++;
                    if(!filling && (filled || jobs.Count!=0))password.Clear();
                };
                password.PasswordChanged+=delegate {loginRevision++;if(!filling)filled=false;};
                remember.Checked+=delegate {loginRevision++;};
                remember.Unchecked+=delegate
                {
                    loginRevision++;
                    if(filling)return;
                    if(ForgetLogin(false)) Set(Ui.T("已取消保存，并清除本机保存的中继账号和密码。"));
                    else
                    {
                        remember.IsChecked=true;
                        Set(Ui.T("无法清除已保存的登录信息，请检查用户目录权限。"),true);
                    }
                };
                RestoreLogin();
            }
        }
        // Only the relay certificate identifier and opted-in IPs are stored here.
        // The system RDP client owns the credentials and the choice to save them.
        private string OptionsFile {get{return file+(Direct?".lan-targets":".rdp-targets");}}
        private string OptionScope {get{return Direct?"LAN1":pair==null?null:pair.CertificateId;}}
        private void LoadDesktopOptions()
        {
            desktopTargets.Clear();
            try
            {
                if(OptionScope!=null && File.Exists(OptionsFile))
                {
                    var lines=File.ReadAllLines(OptionsFile);
                    if(lines.Length>0 && lines[0]==OptionScope)
                        for(int i=1;i<lines.Length;i++)desktopTargets.Add(lines[i]);
                }
            }
            catch(IOException){Set(Ui.T("无法读取远程桌面登录选项，本次请手动登录。"),true);}
            catch(UnauthorizedAccessException){Set(Ui.T("无权读取远程桌面登录选项，本次请手动登录。"),true);}
            RefreshDesktopOption();
        }
        private string DesktopTarget()
        {
            if(Direct)
            {
                try {return Site.LanTarget(target.Text);}
                catch(FormatException){return null;}
            }
            if(relay || pair==null || useGateway.IsChecked!=true)return null;
            IPAddress ip;
            string address=target.Text.Trim();
            if(!IPAddress.TryParse(address,out ip) || !Site.IsPrivateTarget(ip) || ip.ToString()!=address || ip.Equals(pair.Host))return null;
            return address;
        }
        private void RefreshDesktopOption()
        {
            var address=DesktopTarget();
            refreshingDesktop=true;
            try
            {
                rememberDesktop.IsEnabled=address!=null;
                rememberDesktop.IsChecked=address!=null && desktopTargets.Contains(address);
                Get<TextBlock>("DesktopHelp").Text=Direct?(address==null?Ui.T("填写目标内网 IP 后可启用"):Ui.T("首次登录请勾选「记住我」")):
                    useGateway.IsChecked!=true?Ui.T("使用本机 RD 网关后可按目标 IP 保存"):
                    address==null?Ui.T("配对并填写目标 IP 后可启用"):Ui.T("首次登录请勾选「记住我」");
            }
            finally {refreshingDesktop=false;}
        }
        private void ChangeDesktopOption()
        {
            if(refreshingDesktop)return;
            string address=DesktopTarget();
            if(address==null){RefreshDesktopOption();return;}
            SetDesktopOption(address,rememberDesktop.IsChecked==true,true);
        }
        private void SetDesktopOption(string address,bool enabled,bool notify)
        {
            if(enabled)desktopTargets.Add(address);else desktopTargets.Remove(address);
            try
            {
                if(desktopTargets.Count==0)File.Delete(OptionsFile);
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(OptionsFile));
                    var lines=new List<string>{OptionScope};
                    lines.AddRange(desktopTargets);
                    File.WriteAllLines(OptionsFile,lines);
                }
                if(notify)Set(enabled?Ui.T("Windows 可使用此 IP 已保存的账号和密码。首次登录时请在系统窗口勾选「记住我」。"):
                    Ui.T("此 IP 将每次提示登录。要删除 Windows 保存的密码，请点击「管理凭据」。"));
            }
            catch(IOException){Set(Ui.T("登录选项仅在本次运行有效，请检查用户目录。"),true);}
            catch(UnauthorizedAccessException){Set(Ui.T("无权保存登录选项，仅在本次运行有效。"),true);}
        }
        private void RestoreLogin()
        {
            try
            {
                string id,secret;
                if(!saved.Read(pair,out id,out secret)) return;
                filling=true;
                username.Text=id;
                password.Password=secret;
                remember.IsChecked=true;
                filled=true;
            }
            catch(CryptographicException) {Set(Ui.T("已保存的登录信息无法解密，请重新输入。"),true);}
            catch(IOException) {Set(Ui.T("无法读取已保存的登录信息，请重新输入。"),true);}
            catch(UnauthorizedAccessException) {Set(Ui.T("没有权限读取已保存的登录信息。"),true);}
            finally {filling=false;}
        }
        private bool ForgetLogin(bool clearFields)
        {
            try {saved.Forget();}
            catch(IOException) {return false;}
            catch(UnauthorizedAccessException) {return false;}
            filling=true;
            remember.IsChecked=false;
            if(clearFields || filled)password.Clear();
            if(clearFields)username.Clear();
            filled=false;
            filling=false;
            return true;
        }
        internal bool RememberAccepted(AccessRequest request)
        {
            if(relay || Direct || pair==null || remember.IsChecked!=true)return true;
            try { saved.Save(pair,request); return true; }
            catch(CryptographicException) {return false;}
            catch(IOException) {return false;}
            catch(UnauthorizedAccessException) {return false;}
        }
        internal void SaveSettings()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            File.WriteAllLines(file+".settings",new[]{Direct?"lan":Internet?"wan":"vpn",wan.Text.Trim(),external.Text.Trim(),relay?peer.Text.Trim():"",relay?"":target.Text.Trim()});
        }
        private void RefreshLanguage(int previous)
        {
            Ui.Apply(Window);
            Window.Title=relay?Ui.T("远程桌面中继  ·  中继端 4.15"):Ui.T("远程桌面中继  ·  控制端 4.15");
            foreach(string name in new[]{"Heading","Intro","PowerHint","PeerLabel","PeerHint","HereLabel","Hint","Here","Status"})
            {
                var block=Get<TextBlock>(name);
                if(!string.IsNullOrEmpty(block.Text))block.Text=Ui.Relabel(block.Text,previous);
            }
            if(relay)
            {
                pairAction.Content=Ui.T("复制配对码");
                reset.Content=Ui.T("重置配对");
                Get<TextBlock>("Hint").Text=server==null?Ui.T("TCP 45883   ·   关闭此窗口会断开连接。"):
                    Ui.T("TCP 45883   ·   活动目标 ")+server.ActiveCount+" / "+RdpSession.MaxTargets;
            }
            else
            {
                probe.Content=checking?Ui.T("检测中…"):Ui.T("检测中继");
                RefreshDesktopOption();
                foreach(var job in jobs.Values)
                {
                    job.End.Content=Ui.Relabel(job.End.Content as string,previous);
                    job.State.Text=Ui.Relabel(job.State.Text,previous);
                    job.State.ToolTip=Ui.Relabel(job.State.ToolTip as string,previous);
                }
            }
            UpdateView();
        }
        private void Mode()
        {
            endpointRow.Visibility=Internet && !relay?Visibility.Visible:Visibility.Collapsed;
            localRow.Visibility=relay || (!Internet && !Direct)?Visibility.Visible:Visibility.Collapsed;
            if(!relay)
            {
                var visible=Direct?Visibility.Collapsed:Visibility.Visible;
                foreach(string name in new[]{"RelayLogin","GatewayArea","AllowReconnect","Remember","PeerLabel","PeerArea","Probe","Wake","Reset"})
                    Get<FrameworkElement>(name).Visibility=visible;
                Get<TextBlock>("PowerHint").Text=Direct?Ui.T("目标电脑需已开机"):Ui.T("按中继授权自动唤醒");
                desktopUser.Clear();
                allowReconnect.IsChecked=false;
                LoadDesktopOptions();
                UpdateView();
                if(Direct)
                {
                    Get<TextBlock>("Intro").Text=Ui.T("通过局域网直接连接 Windows 电脑");
                    Set(Ui.T("填写目标电脑的内网 IP 即可直连。需要自动唤醒时，请选择「VPN / 内网」并使用中继。"));
                    return;
                }
            }
            if(relay)
            {
                Get<TextBlock>("PeerHint").Text=Internet?Ui.T("可留空，或填写控制端出口 IP"):Ui.T("控制端内网 IP 或 VPN 地址");
                Get<TextBlock>("PeerLabel").Text=Internet?Ui.T("限制来源 IPv4（可选）"):Ui.T("允许的控制端 IP（VPN 或局域网）");
                Get<TextBlock>("HereLabel").Text=Ui.T("配对与唤醒网卡");
            }
            else
            {
                Get<TextBlock>("Intro").Text=Internet?Ui.T("通过网关公网地址连接中继"):Ui.T("通过 VPN 或局域网连接中继");
                Get<TextBlock>("PeerLabel").Text=Ui.T("已配对的中继电脑");
                Get<TextBlock>("Hint").Text=Ui.T("连接时请保持本窗口开启。");
            }
            if(!Locate()) return;
            if(relay) Set(Internet?Ui.T("网关可映射到任一本机 IPv4 地址的 TCP 45883。下方网卡用于配对和唤醒。"):Ui.T("填写控制端实际使用的 VPN 或内网 IP，启动后复制配对码。"));
            else Set(pair==null?Ui.T("请输入中继账号和密码，粘贴中继端提供的配对码。"):
                Internet?Ui.T("请填写网关公网 IPv4 与映射的外部端口。"):Ui.T("已配对，点击连接后会按需唤醒目标电脑。"));
        }
        private void ShowAddress(IPAddress address)
        {
            local=address;
            here.Text=address==null?Ui.T("未连接"):address.ToString();
        }
        private bool LocateRelay()
        {
            var selector=Get<ComboBox>("Adapter");
            var items=new List<LanInterface>();
            try {items=adapters();}
            catch(System.Net.NetworkInformation.NetworkInformationException) {}
            var choice=LanInterface.Choose(items,selectedAddress);
            changingAdapters=true;
            try
            {
                selector.ItemsSource=items;
                selector.SelectedItem=choice;
            }
            finally {changingAdapters=false;}
            if(choice!=null)selectedAddress=choice.Address;
            ShowAddress(choice==null?null:choice.Address);
            if(choice!=null)return true;
            if(pair!=null && pair.Identity!=null)
            {
                Set(Ui.T("原配对地址暂不可用。中继仍可监听所有网卡，请选择可用地址以更新配对和唤醒设置。"),true);
                return false;
            }
            Set(items.Count==0?Ui.T("没有可用的内网 IPv4 地址。请连接有线网络或 Wi-Fi 后点击「刷新网卡」。"):
                Ui.T("原中继地址已不可用。请恢复原网卡或从列表选择新地址。更换地址后需重新配对。"),true);
            return false;
        }
        private bool Locate()
        {
            if(relay)return LocateRelay();
            if(Internet){local=IPAddress.Any;return true;}
            IPAddress address=null;
            try
            {
                if(pair!=null && routeTo!=null)address=routeTo(pair.Host);
                else address=lookup(false)??lookup(true);
            }
            catch(System.Net.NetworkInformation.NetworkInformationException) {}
            Get<TextBlock>("HereLabel").Text=Ui.T("本机来源地址");
            ShowAddress(address);
            if(address!=null)return true;
            Set(Ui.T("未找到可连接中继的内网或 VPN 地址。直接访问已开机电脑可选「局域网直连」。"),true);
            return false;
        }
        private void UpdateView()
        {
            bool busy=jobs.Count!=0;
            bool available=!relay && (Direct || pair!=null) && !checking && jobs.Count<RdpSession.MaxTargets;
            go.IsEnabled=relay || available;
            wake.IsEnabled=available && !Direct;
            probe.IsEnabled=!relay && !Direct && pair!=null && !checking && !busy;
            Get<Button>("GatewaySetup").IsEnabled=!busy;
            internet.IsEnabled=vpn.IsEnabled=lan.IsEnabled=server==null && !busy && !checking;
            wan.IsReadOnly=external.IsReadOnly=busy || checking;
            if(relay)
            {
                Get<TextBlock>("UserCount").Text=users.List().Count+Ui.T(" 位用户  ·  ")+devices.List().Count+Ui.T(" 台唤醒设备");
                go.Content=server==null?Ui.T("启动中继"):Ui.T("停止中继");
                peer.IsReadOnly=server!=null;
                pairAction.IsEnabled=server!=null;
                reset.IsEnabled=server==null && pair!=null;
                ShowServiceState();
            }
            else
            {
                go.Content=Direct?Ui.T("直连远程桌面"):Ui.T("连接远程桌面");
                peer.Text=pair==null?Ui.T("尚未配对"):pair.Host.ToString();
                reset.IsEnabled=!Direct && pair!=null && !busy && !checking;
                pairAction.IsEnabled=!Direct && !busy && !checking;
                Get<Border>("ActivePanel").Visibility=busy?Visibility.Visible:Visibility.Collapsed;
                Get<TextBlock>("ActiveCount").Text=Ui.T("活动连接   ")+jobs.Count+" / "+RdpSession.MaxTargets;
                Get<TextBlock>("Hint").Text=busy?Ui.T("关闭控制端会断开全部连接。"):Direct?Ui.T("使用目标电脑的 Windows 账号登录。"):Ui.T("连接时请保持本窗口开启。");
                if(!available && busy)go.Content=Ui.T("已达连接上限");
            }
        }
        private void Set(string text,bool error=false,bool ok=false)
        {
            status.Text=text;
            status.Foreground=new SolidColorBrush(error?Color.FromRgb(145,62,24):
                ok?Color.FromRgb(9,103,86):Color.FromRgb(52,89,131));
            panel.Background=new SolidColorBrush(error?Color.FromRgb(255,245,234):
                ok?Color.FromRgb(232,249,243):Color.FromRgb(241,246,253));
        }
        internal void Import(string text)
        {
            if(relay || Direct || jobs.Count!=0 || checking)return;
            var next=Pairing.Parse(text);
            if(pair==null || pair.Code!=next.Code)
            {
                if(pair!=null && !ForgetLogin(true))throw new IOException(Ui.T("无法删除原中继的登录信息。"));
                if(File.Exists(OptionsFile))File.Delete(OptionsFile);
                desktopUser.Clear();
                desktopTargets.Clear();
            }
            next.Save(file);
            pair=next;
            RefreshDesktopOption();
            UpdateView();
            if(Locate()) Set(Internet?Ui.T("配对信息已保存。确认公网地址和端口后即可连接。"):Ui.T("已配对，将按需唤醒目标电脑。"),false,true);
        }
        private void PairAction()
        {
            try
            {
                if(relay && (server!=null || (serviceState==ServiceState.Running && pair!=null)))
                {
                    Clipboard.SetText(pair.Code);
                    Set(Ui.T("配对码已复制，请仅在自己的控制端粘贴。"),false,true);
                }
                else if(!relay) Import(Clipboard.GetText());
            }
            catch(FormatException ex) {Set(ex.Message,true);}
            catch(System.Runtime.InteropServices.ExternalException) { Set(Ui.T("剪贴板暂不可用，请再试一次。"),true); }
            catch(IOException) {Set(Ui.T("无法保存配对码，请检查本机用户目录。"),true);}
            catch(CryptographicException) {Set(Ui.T("当前账户无法保护配对信息。"),true);}
            catch(UnauthorizedAccessException) { Set(Ui.T("没有权限保存配对码。"),true);}
        }
        private void Reset()
        {
            if(Direct || server!=null || jobs.Count!=0 || checking || (relay && serviceState!=ServiceState.Absent)) return;
            if(relay && MessageBox.Show(Window,Ui.T("重置会使已有配对码失效。继续吗？"),Ui.T("重置配对"),MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes) return;
            try
            {
                if(!relay && !ForgetLogin(true)) throw new IOException(Ui.T("无法清除已保存的登录信息。"));
                if(!relay)
                {
                    if(File.Exists(OptionsFile))File.Delete(OptionsFile);
                    desktopTargets.Clear();
                    desktopUser.Clear();
                }
                File.Delete(file);
                pair=null;
                RefreshDesktopOption();
                UpdateView();
                Set(relay?Ui.T("已清除配对信息。下次启动中继时会生成新的配对码。"):Ui.T("已移除本机保存的配对信息。"));
            }
            catch(IOException) {Set(Ui.T("无法删除配对记录。"),true);}
            catch(UnauthorizedAccessException) {Set(Ui.T("没有权限删除配对记录。"),true);}
        }
        private bool CanStartRelay()
        {
            return Locate() || (pair!=null && pair.Identity!=null);
        }
        private void Start()
        {
            if(!CanStartRelay()) return;
            if(users.List().Count==0){Set(Ui.T("请先在「管理用户」中创建中继账号并设置允许访问的 IP。"),true);return;}
            try
            {
                IPAddress source=PrepareRelay();
                int id=++generation;
                server=new RdpSession(pair,source,message =>
                {
                    Window.Dispatcher.BeginInvoke(new Action(() => {
                        if(!closed && id==generation && server!=null)
                        {
                            Get<TextBlock>("Hint").Text=Ui.T("TCP 45883   ·   活动目标 ")+server.ActiveCount+" / "+RdpSession.MaxTargets;
                            Set(message);
                        }
                    }));
                },users,devices);
                UpdateView();
                Set(Ui.T("已在所有 IPv4 网卡监听 TCP 45883。")+(source==null?Ui.T("需配对并验证账号。"):Ui.T("仅允许 ")+source+Ui.T(" 的配对连接。")),false,true);
            }
            catch(FormatException ex){Set(ex.Message,true);}
            catch(SocketException ex) {Set(Ui.T("启动失败，请检查本机网卡和 TCP 45883。错误代码 ")+ex.ErrorCode,true);}
            catch(CryptographicException) {Set(Ui.T("当前账户无法保护配对信息。"),true);}
            catch(IOException) {Set(Ui.T("配对码保存失败，请检查用户目录。"),true);}
            catch(UnauthorizedAccessException) {Set(Ui.T("没有权限保存配对信息。"),true);}
        }
        private void Stop()
        {
            generation++;
            if(server!=null) server.Dispose();
            server=null;
            if(!closed)
            {
                UpdateView();
                if(relay)Get<TextBlock>("Hint").Text=Ui.T("TCP 45883   ·   关闭此窗口会断开连接。");
                Set(Ui.T("中继已停止。"));
            }
        }
        private string ConnectionProblem(SocketException error,IPEndPoint endpoint)
        {
            string route=Internet ? Ui.T("公网 TCP ")+endpoint.Port+" → "+pair.Host+":"+Site.Port : Ui.T("内网 → ")+endpoint;
            if(error.SocketErrorCode==SocketError.ConnectionRefused)
                return Ui.T("连接被拒绝（10061）。请确认中继已启动，并核对 ")+route+Ui.T("。");
            if(error.SocketErrorCode==SocketError.TimedOut)
                return Ui.T("连接超时（10060）。请核对 ")+route+Ui.T("，检查路由和防火墙。");
            return route+Ui.T(" 连接失败，错误代码 ")+error.ErrorCode+Ui.T("。");
        }
        private async Task CheckConnection()
        {
            if(checking || relay || Direct || pair==null || jobs.Count!=0 || !Locate()) return;
            IPEndPoint entry;
            try {entry=Internet?Site.Public(wan.Text,external.Text):new IPEndPoint(pair.Host,Site.Port);}
            catch(FormatException ex) {Set(ex.Message,true);return;}
            checking=true;
            go.IsEnabled=wake.IsEnabled=probe.IsEnabled=reset.IsEnabled=pairAction.IsEnabled=false;
            internet.IsEnabled=vpn.IsEnabled=lan.IsEnabled=false;
            external.IsReadOnly=wan.IsReadOnly=true;
            probe.Content=Ui.T("检测中…");
            Set(Ui.T("正在核对中继连接和证书…"));
            try
            {
                await Task.Run(()=>pair.CheckRelay(entry,local));
                if(!closed) Set("TCP "+entry.Port+Ui.T(" 已连通，配对证书匹配。可以输入中继账号和密码进行连接。"),false,true);
            }
            catch(SocketException ex) {if(!closed)Set(ConnectionProblem(ex,entry),true);}
            catch(System.Security.Authentication.AuthenticationException)
            {if(!closed)Set(Ui.T("TCP 已连通，中继证书校验未通过。请核对映射目的地、配对码和系统时间。"),true);}
            catch(IOException)
            {if(!closed)Set(Ui.T("TCP 已连通，中继握手未完成。请核对程序版本、来源限制和映射目的地。"),true);}
            catch(InvalidOperationException)
            {if(!closed)Set(Ui.T("连接已中断，请核对中继运行状态。"),true);}
            finally
            {
                checking=false;
                if(!closed){probe.Content=Ui.T("检测中继");UpdateView();}
            }
        }
        private bool ConfigureGateway()
        {
            if(relay || jobs.Count!=0)return false;
            try
            {
                if(GatewayIdentity.Registered)
                {
                    if(MessageBox.Show(Window,Ui.T("移除当前 Windows 用户的 RdpDesk 本机网关证书和信任记录？下次使用网关时需重新安装。"),
                        Ui.T("移除网关证书"),MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return false;
                    GatewayIdentity.Remove();
                    Set(Ui.T("已移除本机网关证书及信任记录。"));
                    return false;
                }
                if(MessageBox.Show(Window,Ui.T("Windows 需要验证本机 HTTPS 网关。是否为当前用户创建并信任一张有效期 1 年的本机服务器证书？\n\n名称为 RdpDesk Local Gateway，地址为 127.0.0.1 和 localhost。证书将加入当前用户的个人和受信任的根证书存储，适用于该用户下的程序。可在「网关证书」中移除。\n\n请核对 Windows 弹窗中的证书名称后确认。"),
                    Ui.T("安装本机网关证书"),MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return false;
                GatewayIdentity.Install();
                using(GatewayIdentity.Load()){}
                Set(Ui.T("本机网关证书已启用。再次点击「网关证书」可移除。"),false,true);
                return true;
            }
            catch(GatewayException ex){Set(ex.Message,true);}
            catch(CryptographicException){Set(Ui.T("证书操作未完成，请检查 Windows 提示与当前用户的证书策略。"),true);}
            catch(UnauthorizedAccessException){Set(Ui.T("没有权限更新本机网关证书。"),true);}
            catch(IOException){Set(Ui.T("无法更新本机网关证书记录。"),true);}
            return false;
        }
        private async void RequestNativeClose(DesktopJob job)
        {
            var process=job.NativeWindow;
            if(process==null || !job.End.IsEnabled)return;
            job.End.IsEnabled=false;
            try
            {
                if(process.HasExited)return;
                process.CloseMainWindow();
                await Task.Delay(1800);
                if(!Current(job) || process.HasExited)return;
            }
            catch(InvalidOperationException){if(!Current(job))return;}
            catch(System.ComponentModel.Win32Exception){}
            job.End.IsEnabled=true;
            closingAll=false;
            Window.IsEnabled=true;
            Set(job.Ip+Ui.T("  ·  请在这个远程桌面窗口中确认断开或关闭登录对话框。"));
        }
        internal DesktopProfile DirectProfile()
        {
            if(!Direct)throw new InvalidOperationException();
            string ip=Site.LanTarget(target.Text);
            return DesktopProfile.Direct(ip,desktopUser.Text,rememberDesktop.IsChecked==true && desktopTargets.Contains(ip));
        }
        private async Task OpenDirect()
        {
            DesktopJob job=null;
            DesktopProfile profile=null;
            Process native=null;
            try
            {
                string ip=Site.LanTarget(target.Text);
                profile=DirectProfile();
                SaveSettings();
                var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"mstsc.exe"),profile.Arguments);
                info.UseShellExecute=false;
                DateTime launched=DateTime.UtcNow;
                native=Process.Start(info);
                if(native==null)throw new System.ComponentModel.Win32Exception();
                job=AddJob(ip,false);
                job.NativeWindow=native;
                job.End.Content=Ui.T("关闭");
                job.Show(Ui.T("直连窗口已打开"),true);
                job.State.ToolTip=Ui.T("请在 Windows 远程桌面窗口中查看登录状态。");
                Set(ip+Ui.T("  ·  请在远程桌面窗口核对目标证书和 Windows 账号。"));
                target.Focus();
                target.SelectAll();
                target.BringIntoView();
                while(!native.HasExited)await Task.Delay(350);
                int reason=DesktopEvents.Reason(native.Id,launched,ip);
                if(DesktopEvents.IsBlocked(reason))
                {
                    if(desktopTargets.Contains(ip))SetDesktopOption(ip,false,false);
                    RefreshDesktopOption();
                    Set(ip+Ui.T("  ·  Windows 登录失败或账号已锁定。请停止重试并检查已保存的凭据。"),true);
                }
                else Set(ip+Ui.T("  ·  远程桌面窗口已关闭。"));
            }
            catch(FormatException ex){Set(ex.Message,true);}
            catch(IOException){Set(Ui.T("无法写入本次远程桌面配置，请检查用户目录。"),true);}
            catch(UnauthorizedAccessException){Set(Ui.T("无权写入本次远程桌面配置，请检查用户目录。"),true);}
            catch(InvalidOperationException){Set(Ui.T("远程桌面窗口已结束。"));}
            catch(System.ComponentModel.Win32Exception){Set(Ui.T("无法启动或跟踪 Windows 远程桌面，请检查 mstsc.exe。"),true);}
            finally
            {
                if(profile!=null)profile.Dispose();
                if(native!=null)native.Dispose();
                if(job!=null)RemoveJob(job);
            }
        }
        private async void Connect(bool wakeOnly=false)
        {
            if(checking || closingAll || relay)return;
            if(!Direct && (pair==null || !Locate()))return;
            if(jobs.ContainsKey(target.Text.Trim())){Set(Ui.T("该 IP 已在活动连接列表中，请在对应行查看状态或断开。"),true);return;}
            if(jobs.Count>=RdpSession.MaxTargets){Set(Ui.T("已达并发上限，请先结束一条连接。"),true);return;}
            if(Direct)
            {
                if(!wakeOnly)await OpenDirect();
                return;
            }
            IPEndPoint entry;
            AccessRequest request;
            string windowsUser;
            bool reconnectAllowed=!wakeOnly && allowReconnect.IsChecked==true;
            try
            {
                windowsUser=wakeOnly?"":DesktopProfile.Account(desktopUser.Text);
                request=new AccessRequest(username.Text,password.Password,target.Text,wakeOnly);
                if(request.Ip==pair.Host.ToString())throw new FormatException(Ui.T("目标电脑不能是中继电脑本身。"));
                entry=Internet?Site.Public(wan.Text,external.Text):new IPEndPoint(pair.Host,Site.Port);
                SaveSettings();
            }
            catch(FormatException ex) {Set(ex.Message,true);return;}
            catch(IOException) {Set(Ui.T("无法保存地址，请检查用户目录。"),true);return;}
            catch(UnauthorizedAccessException) {Set(Ui.T("无权保存地址。"),true);return;}
            bool gatewayMode=!wakeOnly && useGateway.IsChecked==true;
            bool useSavedDesktop=gatewayMode && rememberDesktop.IsChecked==true && desktopTargets.Contains(request.Ip);
            if(gatewayMode && !GatewayIdentity.Registered)
            {
                if(jobs.Count!=0){Set(Ui.T("请在所有连接结束后配置本机网关证书。"),true);return;}
                if(!ConfigureGateway())return;
            }
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert=null;
            LocalGateway rdGateway=null;
            if(gatewayMode)
            {
                try {cert=GatewayIdentity.Load();rdGateway=new LocalGateway(cert,request.Ip);}
                catch(GatewayException ex){Set(ex.Message,true);return;}
                catch(CryptographicException){Set(Ui.T("无法使用网关证书，请核对 Windows 用户和证书。"),true);return;}
                catch(IOException){Set(Ui.T("无法读取本机网关证书记录。"),true);return;}
                catch(UnauthorizedAccessException){Set(Ui.T("没有权限读取网关证书。"),true);return;}
            }
            var job=AddJob(request.Ip,wakeOnly);
            var operation=job.Cancel;
            var selectedPair=pair;
            var bindAddress=local;
            int revision=loginRevision;
            bool online=false;
            if(!wakeOnly)allowReconnect.IsChecked=false;
            Action<string,bool> finish=(message,error)=>{
                if(!closed && !closingAll) Set(request.Ip+"  ·  "+message,error);
            };
            bool accepted=false,saveFailed=false;
            Process desktopProcess=null;
            DesktopProfile desktopProfile=null;
            int channels=0;
            bool waitingForRetry=false;
            bool waitingForSwitch=false;
            DateTime launched=DateTime.MinValue,channelUtc=DateTime.MinValue;
            int lastReason=DesktopEvents.Unknown;
            Set(request.Ip+Ui.T("  ·  正在验证中继。可在上方输入其他 IP 继续连接。"));
            target.Focus();
            target.SelectAll();
            target.BringIntoView();
            try
            {
                var elapsed=new Stopwatch();
                var hostWait=new Stopwatch();
                Action<Phase> update=phase=>Window.Dispatcher.BeginInvoke(new Action(()=>{
                    if(!Current(job)) return;
                    if(!accepted && (phase==Phase.Authorized || phase==Phase.Checking))
                    {
                        accepted=true;
                        if(revision==loginRevision)saveFailed=!RememberAccepted(request);
                    }
                    job.State.ToolTip=WakePlan.Status(phase);
                    if(phase==Phase.Waking || (phase==Phase.Waiting && !elapsed.IsRunning)) elapsed.Restart();
                    if(phase==Phase.HostChecking)hostWait.Reset();
                    if(phase==Phase.HostWaiting)
                    {
                        if(!hostWait.IsRunning)hostWait.Start();
                        job.Show(Ui.T("等待宿主机  ")+Math.Min(300,(int)hostWait.Elapsed.TotalSeconds)+Ui.T(" / 300 秒"));
                    }
                    else if(phase==Phase.Waiting)
                        job.Show(Ui.T("等待远程桌面  ")+Math.Min(120,(int)elapsed.Elapsed.TotalSeconds)+Ui.T(" / 120 秒"));
                    else job.Show(WakePlan.Status(phase));
                }));
                Action<int> launch=port=>{
                    operation.Token.ThrowIfCancellationRequested();
                    try {desktopProfile=new DesktopProfile(port,windowsUser,request.Ip,rdGateway,useSavedDesktop);}
                    catch(IOException ex){throw new InvalidOperationException(Ui.T("无法创建本次远程桌面配置。"),ex);}
                    catch(UnauthorizedAccessException ex){throw new InvalidOperationException(Ui.T("无权写入本次远程桌面配置。"),ex);}
                    var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"mstsc.exe"),desktopProfile.Arguments);
                    info.UseShellExecute=false;
                    launched=DateTime.UtcNow;
                    desktopProcess=Process.Start(info);
                    if(desktopProcess==null)throw new System.ComponentModel.Win32Exception();
                    Window.Dispatcher.BeginInvoke(new Action(()=>{
                        if(!Current(job))return;
                        job.Show(Ui.T("等待 Windows 登录"));
                        job.State.ToolTip=gatewayMode?Ui.T("本次 RD 网关 127.0.0.1:")+port+Ui.T("。请核对目标证书。"):Ui.T("兼容模式使用本地端口。请核对目标证书。");
                    }));
                };
                Func<bool> desktopOpen=()=>{
                    try {return desktopProcess!=null && !desktopProcess.HasExited;}
                    catch(InvalidOperationException){return false;}
                    catch(System.ComponentModel.Win32Exception){return true;}
                };
                Action showStarted=()=>Window.Dispatcher.BeginInvoke(new Action(()=>{
                    if(!Current(job)) return;
                    online=true;
                    waitingForRetry=waitingForSwitch=false;
                    channels++;
                    job.End.Content=Ui.T("断开");
                    job.Show(Ui.T("正在转发远程桌面"),true);
                    job.State.ToolTip=Ui.T("第 ")+channels+Ui.T(" 条通道。登录结果请查看 Windows 窗口。若提示锁定，请停止登录。");
                }));
                Action started=()=>{channelUtc=DateTime.UtcNow;showStarted();};
                Action reconnecting=()=>Window.Dispatcher.BeginInvoke(new Action(()=>{
                    if(!Current(job)) return;
                    waitingForRetry=true;
                    job.End.Content=Ui.T("取消");
                    job.State.ToolTip=Ui.T("等待 Windows 重新连接。若提示锁定，请取消等待。");
                    job.Show(Ui.T("等待重新接入（120 秒）"));
                }));
                Func<int> reason=()=>{
                    if(desktopProcess==null)return DesktopEvents.Unknown;
                    lastReason=DesktopEvents.Reason(desktopProcess.Id,launched,request.Ip,channelUtc);
                    return lastReason;
                };
                Action switching=()=>Window.Dispatcher.BeginInvoke(new Action(()=>{
                    if(!Current(job))return;
                    waitingForSwitch=true;
                    job.End.Content=Ui.T("取消");
                    job.State.ToolTip=Ui.T("请保持原窗口打开。");
                    job.Show(Ui.T("切换远程桌面通道…"));
                }));
                await Task.Factory.StartNew(()=>RdpSession.Control(selectedPair,request,entry,bindAddress,update,operation.Token,launch,started,
                    reconnecting,desktopOpen,reconnectAllowed,rdGateway,gatewayMode?reason:null,switching),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                if(!closed && wakeOnly)finish(job.State.Text,false);
                if(!closed && !wakeOnly)
                {
                    if(useSavedDesktop && DesktopEvents.IsBlocked(lastReason))
                    {
                        SetDesktopOption(request.Ip,false,false);
                        RefreshDesktopOption();
                    }
                    if(lastReason==DesktopEvents.Locked)finish(Ui.T("Windows 提示账号锁定（3335）。已停止接入，请核对目标账号状态。"),true);
                    else if(lastReason==DesktopEvents.LoginRejected)finish(Ui.T("Windows 登录失败（2055）。请核对账号所属计算机或域，并在「管理凭据」中检查旧密码。"),true);
                    else if(waitingForSwitch && desktopOpen())finish(Ui.T("没有收到 Windows 的第二条网关连接。请核对远程桌面窗口提示。"),true);
                    else if(!reconnectAllowed && channels>0 && desktopOpen())finish(Ui.T("本次连接已关闭。请核对 Windows 提示。若提示账号锁定，请停止尝试。"),false);
                    else if(waitingForRetry && desktopOpen())finish(Ui.T("等待 Windows 重新连接已超时，请关闭原远程桌面窗口后再次连接。"),true);
                    else if(channels>=6 && desktopOpen())finish(Ui.T("Windows 多次断开连接，请核对虚拟机登录账号、证书和系统事件后重新连接。"),true);
                    else finish(Ui.T("远程桌面已结束。"),false);
                }
            }
            catch(System.Security.Authentication.AuthenticationException) {finish(Ui.T("中继证书验证失败。请核对网关地址、系统时间和新版配对码。"),true);}
            catch(TimeoutException ex) {finish(ex.Message,true);}
            catch(PreparationException ex)
            {
                if(ex.Result==Phase.Denied && revision==loginRevision && remember.IsChecked==true && !ForgetLogin(false))
                    finish(Ui.T("账号验证失败，且无法删除已保存的登录信息。"),true);
                else finish(ex.Message,true);
            }
            catch(SocketException ex) {finish(ConnectionProblem(ex,entry),true);}
            catch(GatewayException ex){finish(ex.Message,true);}
            catch(EndOfStreamException) {finish(gatewayMode?Ui.T("RD 网关或中继已断开。请核对证书及 Windows 远程桌面提示。"):Ui.T("中继已断开，请核对允许来源与配对码。"),true);}
            catch(IOException) {finish(Ui.T("连接中断，请检查中继状态、端口映射和配对。"),true);}
            catch(OperationCanceledException) {}
            catch(InvalidOperationException ex) {finish(ex.InnerException is IOException || ex.InnerException is UnauthorizedAccessException?ex.Message:Ui.T("中继连接已关闭。"),true);}
            catch(System.ComponentModel.Win32Exception) {finish(Ui.T("无法打开 Windows 远程桌面，请检查 mstsc.exe。"),true);}
            finally
            {
                if(desktopProcess!=null)desktopProcess.Dispose();
                if(desktopProfile!=null)desktopProfile.Dispose();
                if(cert!=null)cert.Dispose();
                if(!closed && jobs.Count==1 && remember.IsChecked!=true && revision==loginRevision)password.Clear();
                if(!closed)
                {
                    if(operation.IsCancellationRequested) finish((waitingForRetry || waitingForSwitch)?Ui.T("已取消等待 Windows 重新连接。"):online?Ui.T("已断开远程桌面连接。"):Ui.T("已取消等待。已提交的开机操作仍可能完成。"),false);
                    if(saveFailed) finish(Ui.T("中继登录信息未能保存，请检查当前用户的目录权限。"),true);
                }
                RemoveJob(job);
            }
        }
    }
}
