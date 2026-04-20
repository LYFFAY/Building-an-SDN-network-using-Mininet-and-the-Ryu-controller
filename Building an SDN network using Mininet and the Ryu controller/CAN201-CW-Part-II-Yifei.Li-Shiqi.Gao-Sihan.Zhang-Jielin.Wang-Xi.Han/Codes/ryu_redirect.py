from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet, tcp, ipv4


class RedirectController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]  # Support OpenFlow 1.3

    def __init__(self, *args, **kwargs):
        super(RedirectController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}  # Store MAC→port mapping (used to get Server2's port)
        # Server2 IP/MAC specified in the document (cannot be modified)
        self.server2_ip = '10.0.1.3'
        self.server2_mac = '00:00:00:00:01:03'

    # Switch initialization: Add table-miss flow entry (forward to controller)
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # When no matching flow entry is found, forward all packets to the controller for processing
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)  # Table-miss flow entry has no idle timeout

    # Universal flow entry addition function (Document requirement: non-table-miss flow entries have 5-second idle timeout)
    def add_flow(self, datapath, priority, match, actions, idle_timeout=5):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        # Construct and send the flow modification message
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout  # Comply with Task 2 timeout requirement
        )
        datapath.send_msg(mod)

    # Handle Packet-In messages sent by the switch (core redirection logic)
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        # 1. Parse the packet (Ethernet layer → IP layer → TCP layer)
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)  # Avoid variable naming conflict

        # 2. Learn the port corresponding to the MAC address (used to find Server2's port)
        self.mac_to_port.setdefault(datapath.id, {})
        self.mac_to_port[datapath.id][eth.src] = in_port
        # Default port: Flood (prevent errors when Server2's port is not learned)
        out_port = self.mac_to_port[datapath.id].get(eth.dst, ofproto.OFPP_FLOOD)

        # 3. Core logic: Redirect TCP SYN packets from Client→Server1 to Server2
        if ip and tcp_pkt and (tcp_pkt.bits & 0x02):  # Only process TCP SYN packets (0x02 is the SYN flag)
            if ip.src == '10.0.1.5' and ip.dst == '10.0.1.2':  # Only match traffic from Client→Server1
                # 3.1 Get Server2's port (look up from MAC mapping table)
                out_port = self.mac_to_port[datapath.id].get(self.server2_mac, ofproto.OFPP_FLOOD)
                # 3.2 Construct redirection flow entry: Match TCP traffic from Client→Server1, replace destination IP/MAC, then forward to Server2
                match = parser.OFPMatch(
                    eth_type=0x0800,  # Match IPv4 packets
                    ipv4_src=ip.src,   # Source IP: Client (10.0.1.5)
                    ipv4_dst=ip.dst,   # Destination IP: Server1 (10.0.1.2)
                    ip_proto=6,        # Match TCP protocol (protocol number 6)
                    tcp_src=tcp_pkt.src_port,  # Source port: Random port of Client
                    tcp_dst=tcp_pkt.dst_port   # Destination port: Service port of Server1 (e.g., 8080)
                )
                # Redirection actions: Replace destination IP with Server2, replace destination MAC with Server2, forward to Server2's port
                actions = [
                    parser.OFPActionSetField(ipv4_dst=self.server2_ip),  # Replace IP
                    parser.OFPActionSetField(eth_dst=self.server2_mac),  # Replace MAC
                    parser.OFPActionOutput(out_port)  # Forward to Server2
                ]
                # Send the redirection flow entry (priority 10, 5-second idle timeout, comply with document requirements)
                self.add_flow(datapath, 10, match, actions)
                # Print log (verify flow entry installation)
                print(f"=== Redirection flow entry installed: {ip.src}:{tcp_pkt.src_port} → {self.server2_ip}:{tcp_pkt.dst_port} ===")

        # 4. Forward the current packet (redirected SYN packet or other packets)
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data
        )
        datapath.send_msg(out)


if __name__ == '__main__':
    app_manager.run_app([__name__])