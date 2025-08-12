from mininet.topo import Topo
from mininet.net import Mininet
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.node import OVSKernelSwitch, RemoteController
from time import sleep
from datetime import datetime
from random import randrange, choice

# ------------------------------
# Custom Topology Class
# ------------------------------
class MyTopo(Topo):
    """Custom Mininet topology with 6 switches and 18 hosts."""

    def build(self):
        # Create switches
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s2 = self.addSwitch('s2', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s3 = self.addSwitch('s3', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s4 = self.addSwitch('s4', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s5 = self.addSwitch('s5', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s6 = self.addSwitch('s6', cls=OVSKernelSwitch, protocols='OpenFlow13')

        # Create hosts for each switch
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

        # Link each host to its switch
        for i, host in enumerate([h1, h2, h3], start=1):
            self.addLink(host, s1)
        for i, host in enumerate([h4, h5, h6], start=1):
            self.addLink(host, s2)
        for i, host in enumerate([h7, h8, h9], start=1):
            self.addLink(host, s3)
        for i, host in enumerate([h10, h11, h12], start=1):
            self.addLink(host, s4)
        for i, host in enumerate([h13, h14, h15], start=1):
            self.addLink(host, s5)
        for i, host in enumerate([h16, h17, h18], start=1):
            self.addLink(host, s6)

        # Link switches in series
        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s4)
        self.addLink(s4, s5)
        self.addLink(s5, s6)

# ------------------------------
# Utility: Random IP Generator
# ------------------------------
def ip_generator():
    """Randomly generate an IP in the 10.0.0.x range (x from 1 to 18)."""
    return ".".join(["10", "0", "0", str(randrange(1, 19))])

# ------------------------------
# Main Network Function
# ------------------------------
def startNetwork():
    """Create the network, start traffic generation, and run simulation."""
    topo = MyTopo()
    c0 = RemoteController('c0', ip='127.0.0.1', port=6653)
    net = Mininet(topo=topo, link=TCLink, controller=c0)

    net.start()

    # Retrieve all host objects
    hosts = [net.get(f'h{i}') for i in range(1, 19)]

    print("-" * 80)
    print("Starting traffic generation setup...")
    print("-" * 80)

    # Set up h1 as HTTP + Iperf server
    h1 = hosts[0]
    h1.cmd('cd /home/mininet/webserver')
    h1.cmd('python -m SimpleHTTPServer 80 &')
    h1.cmd('iperf -s -p 5050 &')
    h1.cmd('iperf -s -u -p 5051 &')
    sleep(2)

    # Ensure all hosts are in a common downloads directory
    for h in hosts:
        h.cmd('cd /home/mininet/Downloads')

    # Run traffic generation loop
    for i in range(600):
        print("-" * 80)
        print(f"Iteration {i + 1} of 600")
        print("-" * 80)

        for j in range(10):
            src = choice(hosts)
            dst = ip_generator()
            dst_host_num = dst.split('.')[-1]

            print(f"[{src.name}] ICMP -> h{dst_host_num}, TCP/UDP -> h1")

            if j < 9:
                src.cmd(f"ping {dst} -c 100 &")
            else:
                src.cmd(f"ping {dst} -c 100")

            src.cmd("iperf -p 5050 -c 10.0.0.1")
            src.cmd("iperf -p 5051 -u -c 10.0.0.1")

            print(f"[{src.name}] Downloading index.html from h1")
            src.cmd("wget http://10.0.0.1/index.html")

            print(f"[{src.name}] Downloading test.zip from h1")
            src.cmd("wget http://10.0.0.1/test.zip")

        # Cleanup downloads from h1
        h1.cmd("rm -f *.* /home/mininet/Downloads")

    print("-" * 80)
    net.stop()

# ------------------------------
# Script Entry Point
# ------------------------------
if __name__ == '__main__':
    start_time = datetime.now()

    setLogLevel('info')
    startNetwork()

    end_time = datetime.now()
    print(f"Total simulation time: {end_time - start_time}")
