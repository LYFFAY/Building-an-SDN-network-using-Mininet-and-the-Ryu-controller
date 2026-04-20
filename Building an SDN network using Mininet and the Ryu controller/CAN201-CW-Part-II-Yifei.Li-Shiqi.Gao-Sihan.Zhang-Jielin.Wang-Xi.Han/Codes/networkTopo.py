from mininet.net import Mininet
from mininet.node import Controller, OVSSwitch, RemoteController
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

def create_sdn_topology():
    # 1. Create network: Specify Open vSwitch (required for SDN), enable TCLink (optional, ensures link stability)
    net = Mininet(
        controller=None,  # Do not use default controller, will add manually later
        switch=OVSSwitch,
        link=TCLink
    )

    # 2. Add controller (connect to local ovs-controller on port 6633)
    info("*** Adding controller\n")
    c0 = net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6633
    )

    # 3. Add hosts (retain your IP and MAC configurations)
    info("*** Adding hosts\n")
    client = net.addHost('client', ip='10.0.1.5', mac='00:00:00:00:01:05')
    server1 = net.addHost('server1', ip='10.0.1.2', mac='00:00:00:00:01:02')
    server2 = net.addHost('server2', ip='10.0.1.3', mac='00:00:00:00:01:03')

    # 4. Add switch
    info("*** Adding switch\n")
    s1 = net.addSwitch('s1')

    # 5. Connect hosts and switch (critical: ensure correct port association)
    info("*** Creating links\n")
    net.addLink(client, s1)
    net.addLink(server1, s1)
    net.addLink(server2, s1)

    # 6. Start network
    info("*** Starting network\n")
    net.start()

    # Display topology information
    info("=== SDN Network Topology Created ===\n")
    info(f"Client: IP={client.IP()}, MAC={client.MAC()}\n")
    info(f"Server1: IP={server1.IP()}, MAC={server1.MAC()}\n")
    info(f"Server2: IP={server2.IP()}, MAC={server2.MAC()}\n")

    # Start CLI
    info("*** Starting CLI\n")
    CLI(net)

    # Stop network
    info("*** Stopping network\n")
    net.stop()

if __name__ == '__main__':
    # Set log level (show critical information)
    setLogLevel('info')
    # Create topology
    create_sdn_topology()