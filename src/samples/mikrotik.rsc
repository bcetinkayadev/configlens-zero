# ConfigLens Zero synthetic RouterOS sample
/system identity
set name=MT-LAB-EDGE
/ip address
add address=203.0.113.20/24 interface=ether1
add address=10.20.0.1/24 interface=bridge-lan
/interface vlan
add name=vlan50-guest vlan-id=50 interface=bridge-lan
/ip service
set telnet disabled=no address=0.0.0.0/0
set www disabled=no address=0.0.0.0/0
set winbox disabled=no address=0.0.0.0/0
/ip firewall filter
add chain=forward action=accept src-address=0.0.0.0/0 dst-address=0.0.0.0/0 protocol=tcp dst-port=3389 log=no comment="unrestricted-rdp-demo"
add chain=forward action=accept src-address=10.20.50.0/24 dst-address=10.20.0.0/24 protocol=tcp dst-port=443 log=yes comment="guest-https-demo"
/ip firewall nat
add chain=dstnat action=dst-nat in-interface=ether1 dst-port=3389 protocol=tcp to-addresses=10.20.0.50
/user
add name=admin group=full password=DEMO-ONLY-NOT-A-REAL-SECRET
/snmp
set enabled=yes community=private
/system ntp client
set enabled=no
