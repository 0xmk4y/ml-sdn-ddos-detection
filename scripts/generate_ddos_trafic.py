from mininet.topo import Topo
from mininet.net import Mininet
# from mininet.node import CPULimitedHost
from mininet.link import TCLink
# from mininet.util import dumpNodeConnections
from mininet.log import setLogLevel
# from mininet.cli import CLI
from mininet.node import OVSKernelSwitch, RemoteController
from time import sleep
from datetime import datetime
from random import randrange, choice


# ------------------------------
# Custom Topology Class
# ------------------------------
class MyTopo(Topo):
    """Defines a custom topology with 6 switches and 18 hosts"""

    def build(self):

        # Create switches (OpenFlow 1.3 enabled)
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s2 = self.addSwitch('s2', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s3 = self.addSwitch('s3', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s4 = self.addSwitch('s4', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s5 = self.addSwitch('s5', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s6 = self.addSwitch('s6', cls=OVSKernelSwitch, protocols='OpenFlow13')

        # Create hosts with unique MAC and IP addresses
        h1 = self.addHost('h1', cpu=1.0/20, mac="00:00:00:00:00:01", ip="10.0.0.1/24")
        h2 = self.addHost('h2', cpu=1.0/20, mac="00:00:00:00:00:02", ip="10.0.0.2/24")
        h3 = self.addHost('h3', cpu=1.0/20, mac="00:00:00:00:00:03", ip="10.0.0.3/24")
        h4 = self.addHost('h4', cpu=1.0/20, mac="00:00:00:00:00:04", ip="10.0.0.4/24")
        h5 = self.addHost('h5', cpu=1.0/20, mac="00:00:00:00:00:05", ip="10.0.0.5/24")
        h6 = self.addHost('h6', cpu=1.0/20, mac="00:00:00:00:00:06", ip="10.0.0.6/24")
        h7 = self.addHost('h7', cpu=1.0/20, mac="00:00:00:00:00:07", ip="10.0.0.7/24")
        h8 = self.addHost('h8', cpu=1.0/20, mac="00:00:00:00:00:08", ip="10.0.0.8/24")
        h9 = self.addHost('h9', cpu=1.0/20, mac="00:00:00:00:00:09", ip="10.0.0.9/24")
        h10 = self.addHost('h10', cpu=1.0/20, mac="00:00:00:00:00:10", ip="10.0.0.10/24")
        h11 = self.addHost('h11', cpu=1.0/20, mac="00:00:00:00:00:11", ip="10.0.0.11/24")
        h12 = self.addHost('h12', cpu=1.0/20, mac="00:00:00:00:00:12", ip="10.0.0.12/24")
        h13 = self.addHost('h13', cpu=1.0/20, mac="00:00:00:00:00:13", ip="10.0.0.13/24")
        h14 = self.addHost('h14', cpu=1.0/20, mac="00:00:00:00:00:14", ip="10.0.0.14/24")
        h15 = self.addHost('h15', cpu=1.0/20, mac="00:00:00:00:00:15", ip="10.0.0.15/24")
        h16 = self.addHost('h16', cpu=1.0/20, mac="00:00:00:00:00:16", ip="10.0.0.16/24")
        h17 = self.addHost('h17', cpu=1.0/20, mac="00:00:00:00:00:17", ip="10.0.0.17/24")
        h18 = self.addHost('h18', cpu=1.0/20, mac="00:00:00:00:00:18", ip="10.0.0.18/24")

        # Connect hosts to respective switches
        for host, switch in [(h1, s1), (h2, s1), (h3, s1),
                             (h4, s2), (h5, s2), (h6, s2),
                             (h7, s3), (h8, s3), (h9, s3),
                             (h10, s4), (h11, s4), (h12, s4),
                             (h13, s5), (h14, s5), (h15, s5),
                             (h16, s6), (h17, s6), (h18, s6)]:
            self.addLink(host, switch)

        # Connect switches in a chain
        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s4)
        self.addLink(s4, s5)
        self.addLink(s5, s6)

# ------------------------------
# Utility: Random IP Generator
# ------------------------------
def ip_generator():
    """Generates a random IP in the range 10.0.0.1 - 10.0.0.18"""
    return ".".join(["10", "0", "0", str(randrange(1, 19))])

# ------------------------------
# Main Network Function
# ------------------------------
def startNetwork():

    # Build topology and connect to remote controller
    topo = MyTopo()
    c0 = RemoteController('c0', ip='127.0.0.1', port=6653)
    net = Mininet(topo=topo, link=TCLink, controller=c0)

    net.start()

    # Retrieve host objects
    hosts = [net.get(f'h{i}') for i in range(1, 19)]

    # Start a simple HTTP server on h1
    h1 = hosts[0]
    h1.cmd('cd /home/mininet/webserver')
    h1.cmd('python -m SimpleHTTPServer 80 &')

    # ------------------------------
    # Attack Simulations
    # ------------------------------

    # ICMP (Ping) Flood
    src = choice(hosts)
    dst = ip_generator()
    print("\n" + "-"*80)
    print("[*] Performing ICMP (Ping) Flood")
    print(f"    Source: {src}, Destination: {dst}")
    print("-"*80)
    src.cmd(f"timeout 20s hping3 -1 -V -d 120 -w 64 -p 80 --rand-source --flood {dst}")
    sleep(100)

    # UDP Flood
    src = choice(hosts)
    dst = ip_generator()
    print("\n" + "-"*80)
    print("[*] Performing UDP Flood")
    print(f"    Source: {src}, Destination: {dst}")
    print("-"*80)
    src.cmd(f"timeout 20s hping3 -2 -V -d 120 -w 64 --rand-source --flood {dst}")
    sleep(100)

    # TCP SYN Flood
    src = choice(hosts)
    print("\n" + "-"*80)
    print("[*] Performing TCP SYN Flood")
    print(f"    Source: {src}, Destination: 10.0.0.1")
    print("-"*80)
    src.cmd("timeout 20s hping3 -S -V -d 120 -w 64 -p 80 --rand-source --flood 10.0.0.1")
    sleep(100)

    # LAND Attack
    src = choice(hosts)
    dst = ip_generator()
    print("\n" + "-"*80)
    print("[*] Performing LAND Attack")
    print(f"    Source/Destination: {dst}")
    print("-"*80)
    src.cmd(f"timeout 20s hping3 -1 -V -d 120 -w 64 --flood -a {dst} {dst}")
    sleep(100)

    print("\n" + "-"*80)
    print("[*] Attack Simulation Complete")
    print("-"*80)

    net.stop()

# ------------------------------
# Script Entry Point
# ------------------------------
if __name__ == '__main__':
    start = datetime.now()
    setLogLevel('info')
    startNetwork()
    end = datetime.now()
    print(f"\nTotal Execution Time: {end - start}")
