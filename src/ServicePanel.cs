using System;
using System.IO;
using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace RdpDesk
{
    internal sealed partial class Desk
    {
        private ServiceState serviceState;
        private DispatcherTimer servicePoll;
        private bool serviceBusy;
        private void InitServices()
        {
            Get<Border>("ServiceArea").Visibility=Visibility.Visible;
            Get<Button>("InstallService").Click+=delegate {ManageService("install");};
            Get<Button>("RemoveService").Click+=delegate {ManageService("remove");};
            serviceState=ServiceSetup.State();
            servicePoll=new DispatcherTimer{Interval=TimeSpan.FromSeconds(3)};
            servicePoll.Tick+=delegate {
                if(closed || serviceBusy || !Window.IsEnabled)return;
                var next=ServiceSetup.State();
                if(next!=serviceState){serviceState=next;UpdateView();ServiceInfo();}
                if(serviceState==ServiceState.Running && local==null)
                {
                    LocateRelay();
                    ServiceInfo();
                }
            };
            Window.Loaded+=delegate {servicePoll.Start();ServiceInfo();};
        }
        private void ServiceInfo()
        {
            if(serviceState==ServiceState.Running && local==null)
                Set(Ui.T("服务正在监听所有 IPv4 网卡。原配对地址不可用，内网配对和唤醒可能受影响。"),true);
            else if(serviceState==ServiceState.Running)
                Set(Ui.T("服务正在运行，关闭此窗口不会中断连接。"),false,true);
            else if(serviceState==ServiceState.Stopped)Set(Ui.T("启动服务时应用当前配置并恢复开机自启。"));
            else if(serviceState==ServiceState.Inaccessible || serviceState==ServiceState.Foreign)
                Set(Ui.T("服务状态不可用。请检查 Windows 服务管理器及当前账号。"),true);
            else if(serviceState==ServiceState.Absent && server==null)Mode();
        }
        private void ShowServiceState()
        {
            bool absent=serviceState==ServiceState.Absent;
            bool running=serviceState==ServiceState.Running;
            bool stopped=serviceState==ServiceState.Stopped;
            bool idle=!serviceBusy && server==null;
            bool editable=(absent || stopped) && !serviceBusy;
            Get<ComboBox>("Adapter").IsEnabled=Get<Button>("RefreshAdapters").IsEnabled=editable && idle;
            var state=Get<TextBlock>("ServiceState");
            state.Text=serviceBusy?Ui.T("正在更新服务状态…"):absent?Ui.T("未安装"):running?Ui.T("服务运行中"):
                stopped?Ui.T("服务已停止"):serviceState==ServiceState.Foreign?Ui.T("同名服务由其他程序管理"):
                serviceState==ServiceState.Inaccessible?Ui.T("请使用安装服务的 Windows 账号"):Ui.T("正在更新服务状态…");
            state.Foreground=running?Brushes.SeaGreen:Brushes.SlateGray;
            Get<Button>("InstallService").IsEnabled=absent && idle;
            Get<Button>("RemoveService").IsEnabled=(running || stopped) && idle;
            Get<TextBlock>("ServiceHelp").Text=server!=null?Ui.T("请先停止窗口中继，再安装服务。"):
                running?Ui.T("停止服务后可修改账号、设备和来源限制。"):stopped?Ui.T("启动服务时应用当前配置并恢复开机自启。"):
                absent?Ui.T("安装后自动启动，Windows 无人登录时也可运行。"):Ui.T("服务状态不可用。请检查 Windows 服务管理器及当前账号。");
            Get<Button>("Manage").IsEnabled=Get<Button>("Devices").IsEnabled=editable;
            internet.IsEnabled=vpn.IsEnabled=editable && idle;
            peer.IsReadOnly=!editable || !idle;
            reset.IsEnabled=absent && idle && pair!=null;
            pairAction.IsEnabled=!serviceBusy && (server!=null || (running && pair!=null));
            go.IsEnabled=!serviceBusy && (absent || running || stopped);
            if(server==null)
            {
                go.Content=running?Ui.T("停止服务"):stopped?Ui.T("启动服务"):Ui.T("启动中继");
                Get<TextBlock>("Hint").Text=running?Ui.T("关闭窗口后服务继续运行。"):
                    stopped?Ui.T("服务已安装"):Ui.T("TCP 45883   ·   关闭此窗口会断开连接。");
            }
        }
        private IPAddress PrepareRelay()
        {
            var advertised=local??pair.Host;
            var source=ServiceData.ParseSource(Internet,peer.Text,advertised);
            SaveSettings();
            if(pair==null || pair.Identity==null || pair.Identity.NotAfter<=DateTime.Now || !pair.Host.Equals(advertised))
            {
                var next=Pairing.Create(advertised);
                next.Save(file);
                pair=next;
            }
            return source;
        }
        private async void ManageService(string action)
        {
            if(!relay || serviceBusy || server!=null)return;
            if(action=="remove" || action=="stop")
            {
                if(MessageBox.Show(Window,action=="remove"?Ui.T("删除服务将断开所有连接。保留原有配对、账号和设备。是否继续？"):
                    Ui.T("停止服务将断开所有连接并暂停开机自启。是否继续？"),Ui.T("Windows 服务"),
                    MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            }
            try
            {
                if(action=="install" || action=="start")
                {
                    if(!CanStartRelay())return;
                    if(users.List().Count==0){Set(Ui.T("请先在「管理用户」中创建中继账号并设置允许访问的 IP。"),true);return;}
                    PrepareRelay();
                }
                serviceBusy=true;
                UpdateView();
                Set(Ui.T("正在等待管理员授权或服务响应…"));
                var info=new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
                    "--manage "+action+" "+ServiceSetup.UserId){UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden};
                int code=await Task.Run(()=>{
                    using(var helper=Process.Start(info))
                    {
                        if(helper==null)return 1223;
                        helper.WaitForExit();
                        return helper.ExitCode;
                    }
                });
                if(code!=0){ServiceError(code);return;}
                Set(action=="install"?Ui.T("已安装并启动服务，已启用开机自启。"):
                    action=="remove"?Ui.T("已删除服务，保留原有配对、用户和设备配置。"):
                    action=="start"?Ui.T("已启动服务，已启用开机自启。"):Ui.T("已停止服务并暂停开机自启。"),false,true);
            }
            catch(System.ComponentModel.Win32Exception e){ServiceError(e.NativeErrorCode);}
            catch(FormatException e){Set(e.Message,true);}
            catch(CryptographicException){Set(Ui.T("当前账户无法保护配对信息。"),true);}
            catch(UnauthorizedAccessException){ServiceError(5);}
            catch(IOException){Set(Ui.T("配对码保存失败，请检查用户目录。"),true);}
            catch(InvalidOperationException){ServiceError(13);}
            finally
            {
                serviceBusy=false;
                serviceState=ServiceSetup.State();
                UpdateView();
            }
        }
        private void ServiceError(int code)
        {
            Set(code==1223?Ui.T("已取消管理员授权。"):code==5?Ui.T("请使用原 Windows 管理员账号授权，确保服务可读取原配置。"):
                code==183?Ui.T("已有同名目录或服务，请检查安装状态。"):Ui.T("服务操作失败，请检查服务配置和端口。错误代码 ")+code,true);
        }
    }
}
