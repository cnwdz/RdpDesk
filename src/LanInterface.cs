using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Collections.Generic;

namespace RdpDesk
{
    internal sealed class LanInterface
    {
        internal readonly string Name;
        internal readonly IPAddress Address, Mask;
        internal readonly bool Gateway, Tunnel;
        internal LanInterface(string name,IPAddress address,IPAddress mask,bool gateway,bool tunnel)
        {
            Name=name;Address=address;Mask=mask;Gateway=gateway;Tunnel=tunnel;
        }
        public override string ToString(){return Address+"   ·   "+Name;}
        internal IPAddress Broadcast
        {
            get
            {
                if(Mask==null || Mask.AddressFamily!=AddressFamily.InterNetwork)return null;
                var bytes=Address.GetAddressBytes();
                var mask=Mask.GetAddressBytes();
                uint bits=0;
                for(int i=0;i<4;i++)
                {
                    bits=(bits<<8)|mask[i];
                    bytes[i]=(byte)(bytes[i]|(255-mask[i]));
                }
                uint hosts=~bits;
                if(bits==0 || hosts<3 || (hosts&(hosts+1))!=0)return null;
                var result=new IPAddress(bytes);
                if(!Site.IsPrivateTarget(result) || result.Equals(Address))return null;
                return result;
            }
        }
        internal static List<LanInterface> Available()
        {
            var list=new List<LanInterface>();
            foreach(var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    if(adapter.OperationalStatus!=OperationalStatus.Up ||
                       adapter.NetworkInterfaceType==NetworkInterfaceType.Loopback)continue;
                    var info=adapter.GetIPProperties();
                    bool gateway=false;
                    try {gateway=info.GatewayAddresses.Any(g=>g.Address.AddressFamily==AddressFamily.InterNetwork &&
                        !g.Address.Equals(IPAddress.Any));}
                    catch(NetworkInformationException){}
                    bool tunnel=adapter.NetworkInterfaceType==NetworkInterfaceType.Ppp ||
                        adapter.NetworkInterfaceType==NetworkInterfaceType.Tunnel;
                    foreach(var item in info.UnicastAddresses)
                    {
                        if(!Site.IsPrivateTarget(item.Address))continue;
                        if(item.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Duplicate ||
                           item.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Tentative ||
                           item.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Invalid)continue;
                        IPAddress mask=null;
                        try {mask=item.IPv4Mask;}
                        catch(NetworkInformationException){}
                        catch(NotSupportedException){}
                        list.Add(new LanInterface(adapter.Name,item.Address,mask,gateway,tunnel));
                    }
                }
                catch(NetworkInformationException){continue;}
                catch(NotSupportedException){continue;}
            }
            return Rank(list);
        }
        internal static List<LanInterface> Rank(IEnumerable<LanInterface> items)
        {
            return items.Where(n=>Site.IsPrivateTarget(n.Address))
                .OrderByDescending(n=>n.Gateway && !n.Tunnel)
                .ThenBy(n=>n.Tunnel).ThenByDescending(n=>n.Gateway)
                .ThenBy(n=>n.Name,StringComparer.OrdinalIgnoreCase).ThenBy(n=>n.Address.ToString())
                .GroupBy(n=>n.Address).Select(group=>group.First()).ToList();
        }
        internal static LanInterface Choose(List<LanInterface> items,IPAddress preferred)
        {
            if(preferred==null)return items.FirstOrDefault();
            return items.FirstOrDefault(n=>n.Address.Equals(preferred));
        }
        internal static IPAddress RouteTo(IPAddress destination)
        {
            // A UDP connect asks Windows to select a source address without sending a packet.
            if(!Site.IsPrivateTarget(destination))return null;
            try
            {
                using(var route=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp))
                {
                    route.Connect(new IPEndPoint(destination,Site.Port));
                    var address=((IPEndPoint)route.LocalEndPoint).Address;
                    return Site.IsPrivateTarget(address)?address:null;
                }
            }
            catch(SocketException){return null;}
        }
        internal static IPEndPoint WakeEndpoint(IPAddress local)
        {
            try
            {
                if(local==null)return null;
                var choice=Choose(Available(),local);
                var broadcast=choice==null?null:choice.Broadcast;
                return broadcast==null?null:new IPEndPoint(broadcast,9);
            }
            catch(NetworkInformationException){return null;}
        }
    }
}
