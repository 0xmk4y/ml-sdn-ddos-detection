"""
# Main Mininet Topology with Remote Controller
--------------------------------------------
This topology consists of 6 switches (s1-s6), each connected to 3 hosts (total: 18 hosts).
The switches are connected in a linear chain: s1 ↔ s2 ↔ s3 ↔ s4 ↔ s5 ↔ s6.
A Remote Controller (127.0.0.1:6653) is used to manage the network via OpenFlow 1.3.
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.cli import CLI
from mininet.node import OVSKernelSwitch, RemoteController


class MyTopo(Topo):
    """Custom topology: 6 switches, each with 3 hosts."""

    def build(self):
        # Create switches (Open vSwitch with OpenFlow 1.3)
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s2 = self.addSwitch('s2', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s3 = self.addSwitch('s3', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s4 = self.addSwitch('s4', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s5 = self.addSwitch('s5', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s6 = self.addSwitch('s6', cls=OVSKernelSwitch, protocols='OpenFlow13')

        # Helper function to add hosts to a switch
        def add_hosts_for_switch(switch, start_index):
            for i in range(start_index, start_index + 3):
                self.addLink(
                    self.addHost(
                        f'h{i}', 
                        cpu=1.0 / 20,  # Limit CPU usage per host
                        mac=f"00:00:00:00:00:{i:02d}",  # MAC address
                        ip=f"10.0.0.{i}/24"  # IP address
                    ),
                    switch
                )

        # Add hosts for each switch
        add_hosts_for_switch(s1, 1)
        add_hosts_for_switch(s2, 4)
        add_hosts_for_switch(s3, 7)
        add_hosts_for_switch(s4, 10)
        add_hosts_for_switch(s5, 13)
        add_hosts_for_switch(s6, 16)

        # Connect switches in a linear topology
        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s4)
        self.addLink(s4, s5)
        self.addLink(s5, s6)


def startNetwork():
    """Start the Mininet network with the defined topology."""
    topo = MyTopo()
    
    # Use Remote Controller (change IP/port if needed)
    c0 = RemoteController('c0', ip='127.0.0.1', port=6653)
    
    # Create network with TCLink for bandwidth/latency control
    net = Mininet(topo=topo, link=TCLink, controller=c0)
    
    net.start()  # Start network
    CLI(net)     # Launch interactive Mininet CLI
    net.stop()   # Stop network after exiting CLI


if __name__ == '__main__':
    setLogLevel('info')  # Display informational logs
    startNetwork()
