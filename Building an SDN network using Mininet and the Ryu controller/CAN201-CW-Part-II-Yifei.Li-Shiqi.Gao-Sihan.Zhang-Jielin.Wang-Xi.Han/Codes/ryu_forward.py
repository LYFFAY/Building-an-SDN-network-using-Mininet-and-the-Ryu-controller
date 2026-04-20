from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet, tcp, ipv4


class ForwardController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ForwardController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}  # MAC address → port mapping table

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Forward to controller for processing when flow entry is missing
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions, idle_timeout=0)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=5):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout
        )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        # Parse packet data
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)  # Ethernet layer
        ip = pkt.get_protocol(ipv4.ipv4)  # IP layer
        tcp_pkt = pkt.get_protocol(tcp.tcp)  # TCP layer

        # Record port corresponding to MAC address (for learning forwarding ports)
        self.mac_to_port.setdefault(datapath.id, {})
        self.mac_to_port[datapath.id][eth.src] = in_port

        # Critical fix: Define default out_port (flood) first to avoid scope issues
        out_port = self.mac_to_port[datapath.id].get(eth.dst, ofproto.OFPP_FLOOD)

        # Handle TCP SYN packets (first packet of connection establishment)
        if ip and tcp_pkt and (tcp_pkt.bits & 0x02):  # 0x02 is SYN flag bit
            if ip.dst == '10.0.1.2':  # Destination IP is Server1
                # Override out_port to the port corresponding to Server1
                out_port = self.mac_to_port[datapath.id].get(eth.dst, ofproto.OFPP_FLOOD)

                # Match TCP traffic and install flow table entry
                match = parser.OFPMatch(
                    eth_type=0x0800,  # Match IPv4
                    ipv4_src=ip.src,
                    ipv4_dst=ip.dst,
                    ip_proto=6,  # 6 represents TCP protocol
                    tcp_src=tcp_pkt.src_port,  # Source port
                    tcp_dst=tcp_pkt.dst_port  # Destination port
                )
                actions = [parser.OFPActionOutput(out_port)]
                self.add_flow(datapath, 10, match, actions)  # Install flow table entry
                print(f"=== Forwarding flow table installed: {ip.src}:{tcp_pkt.src_port} → {ip.dst}:{tcp_pkt.dst_port} ===")

        # Other packets (e.g., Ping, subsequent TCP packets) use default out_port (flood/learned port)
        actions = [parser.OFPActionOutput(out_port)]

        # Forward current packet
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