# SOURCES — Networking Lab

Each of the 100 stations names the standard or reference its numbers and behaviour come from, and the simplification made for teaching. Numbers are taken from the document, not invented.

| # | Station | Source | URL |
|---|---|---|---|
| 1 | الباكيت بيتكسّى وهو نازل الطبقات / A packet gets wrapped as it goes down the stack | RFC 791 (IPv4), RFC 9293 (TCP), IEEE 802.3 frame format | https://en.wikipedia.org/wiki/OSI_model |
| 2 | سبع طبقات ولا أربع؟ نفس الكلام بأسماء مختلفة / Seven layers or four? The same thing, renamed | RFC 1122 §1.1.3 (layering), RFC 9293 | https://en.wikipedia.org/wiki/Internet_protocol_suite |
| 3 | كام بايت من كل بايت بتشيله فاضي؟ / How many of your bytes are just headers? | IEEE 802.3 frame format, RFC 791, RFC 9293, RFC 768 | https://en.wikipedia.org/wiki/Ethernet_frame |
| 4 | لما الباكيت أكبر من الخط بيتقطّع / When the packet outgrows the link, it breaks up | RFC 791 §3.2 (fragmentation), RFC 1191 (PMTUD), RFC 8200 §5 (IPv6) | https://en.wikipedia.org/wiki/IP_fragmentation |
| 5 | الخط السريع مش سريع لو الأنبوب فاضي / A fast link is not fast when the pipe is empty | RFC 1323 / RFC 7323 (window scaling), RFC 9293 | https://en.wikipedia.org/wiki/Bandwidth-delay_product |
| 6 | خط محجوز ولا حزم بتتزاحم؟ / A reserved line, or packets that share | Kurose & Ross, Computer Networking §1.3; RFC 791 (datagram model) | https://en.wikipedia.org/wiki/Packet_switching |
| 7 | كل راوتر بياخد الباكيت كله قبل ما يبعته / Every router swallows the packet before forwarding it | IEEE 802.3 (frame), Kurose & Ross §1.4 (per-hop delay) | https://en.wikipedia.org/wiki/Store_and_forward |
| 8 | تأخير السلك مش تأخير الإرسال / Time on the wire is not time in the transmitter | Kurose & Ross §1.4; ITU-T G.652 (fibre, n≈1.47) | https://en.wikipedia.org/wiki/Propagation_delay |
| 9 | هَب ولا سويتش؟ نفس الكابل، عالم مختلف / Hub or switch? Same cable, a different world | IEEE 802.3 §4 (MAC, CSMA/CD), §3.2 (full duplex) | https://en.wikipedia.org/wiki/Carrier-sense_multiple_access_with_collision_detection |
| 10 | إزاي كابل واحد بيشيل مية مكالمة؟ / How one cable carries a hundred conversations | ITU-T G.694.1 (DWDM grid), ITU-T G.709 (OTN), Kurose & Ross §1.3 | https://en.wikipedia.org/wiki/Multiplexing |
| 11 | الإطار اللي كل حاجة بتمشي جوّاه / The frame everything rides in | IEEE 802.3-2018 §3.2 (frame format), §3.2.9 (FCS) | https://en.wikipedia.org/wiki/Ethernet_frame |
| 12 | عنوان MAC مش رقم عشوائي / A MAC address is not a random number | IEEE 802-2014 §4 (address format), IEEE OUI registry, RFC 1112 (multicast MAC) | https://en.wikipedia.org/wiki/MAC_address |
| 13 | لما اتنين بيتكلموا في نفس اللحظة / When two stations talk at once | IEEE 802.3-2018 §4.2.3.2.5 (backoff), §4.2.4 (jam) | https://en.wikipedia.org/wiki/Exponential_backoff |
| 14 | السويتش بيتعلّم لوحده، من غير أي إعداد / A switch teaches itself, with no configuration | IEEE 802.1D §7 (MAC bridge learning, ageing) | https://en.wikipedia.org/wiki/MAC_address#Unicast_vs._multicast |
| 15 | باكيت بث واحد، عشرين نسخة / One broadcast, twenty copies | IEEE 802.1Q (VLAN), RFC 2131 (DHCP broadcast), RFC 826 (ARP) | https://en.wikipedia.org/wiki/Broadcast_domain |
| 16 | مين صاحب العنوان ده؟ ARP / Who owns this address? ARP | RFC 826 (ARP), RFC 5227 (address conflict detection) | https://en.wikipedia.org/wiki/Address_Resolution_Protocol |
| 17 | ARP ما بيسألش «مين بعت؟» / ARP never asks who sent that | RFC 826, RFC 5227; Cisco DAI (802.1D bridge security) | https://en.wikipedia.org/wiki/ARP_spoofing |
| 18 | عنوانين لنفس الجهاز = شبكة بتتلخبط / Two devices, one address: a confused network | RFC 5227 (IPv4 address conflict detection), RFC 2131 (DHCP) | https://en.wikipedia.org/wiki/IP_address_conflict |
| 19 | الثقب الأسود: باكيت بيختفي بدون خطأ / The black hole: a packet that vanishes without an error | RFC 1191 (PMTUD), RFC 8899 (DPLPMTUD), RFC 8200 (IPv6) | https://en.wikipedia.org/wiki/Path_MTU_Discovery |
| 20 | من 10 ميجا لـ400 جيجا: سلّم إيثرنت / From 10 Mbps to 400 Gbps: the Ethernet ladder | IEEE 802.3-2018 (clauses 3, 36, 49, 80, 91), IEEE 802.3bs (400G) | https://en.wikipedia.org/wiki/Ethernet_physical_layer |
| 21 | عشرين بايت بتحكم في كل رحلة / Twenty bytes that steer every journey | RFC 791 §3.1 (header format), RFC 2474 (DSCP) | https://en.wikipedia.org/wiki/IPv4_header |
| 22 | ليه الأقسام القديمة (Class A/B/C) ماتت / Why the old address classes died | RFC 791 (classful), RFC 1519 / RFC 4632 (CIDR) | https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing |
| 23 | القناع هو اللي بيرسم حدود الشبكة / The mask draws the boundary of the network | RFC 950 (subnetting), RFC 4632 (CIDR) | https://en.wikipedia.org/wiki/Subnetwork |
| 24 | قسّم شبكة /24 بأربع طرق / Split a /24 four ways | RFC 950 (subnetting), RFC 4632 (CIDR) | https://en.wikipedia.org/wiki/Subnetwork |
| 25 | كل قسم بياخد على قدّه بالظبط / Every department gets exactly its size | RFC 1009 §2.1 (variable-length subnet masks), RFC 4632 | https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing#VLSM |
| 26 | ليه 2^n ناقص اتنين؟ / Why two to the n minus two? | RFC 950, RFC 3021 (/31 point-to-point), RFC 4632 | https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing |
| 27 | عناوين مش بتطلع على الإنترنت / Addresses that never leave the building | RFC 1918, RFC 6598 (CGNAT), RFC 3927 (link-local) | https://en.wikipedia.org/wiki/Private_network |
| 28 | عناوين ليها معنى خاص / Addresses with a special meaning | RFC 5735 / RFC 6890 (special-purpose registry), RFC 3927 (APIPA) | https://en.wikipedia.org/wiki/Reserved_IP_addresses |
| 29 | أربع شبكات بتتجمّع في مسار واحد / Four networks collapse into one route | RFC 1519 / RFC 4632 (CIDR, aggregation) | https://en.wikipedia.org/wiki/Supernetwork |
| 30 | أطول بادئة بتفوز / The most specific route wins | RFC 1812 §5.2.4.3 (longest match), RFC 4632 | https://en.wikipedia.org/wiki/Longest_prefix_match |
| 31 | مسار ثابت: قرار مكتوب بإيدك / A static route: a decision written by hand | RFC 1812 §5 (route selection), RFC 4632 | https://en.wikipedia.org/wiki/Static_routing |
| 32 | الـTTL هو اللي بيرسم خريطة الطريق / The TTL is what draws the map | RFC 791 (TTL), RFC 792 (ICMP type 11), RFC 8200 (Hop Limit) | https://en.wikipedia.org/wiki/Traceroute |
| 33 | المسار الافتراضي: آخر باب / The default route: the last door out | RFC 1812 §5.2.4.3, RFC 4632 | https://en.wikipedia.org/wiki/Default_route |
| 34 | الخبر الوحش بيلف forever: عدّاد اللانهاية / Bad news travels in circles: count to infinity | RFC 2453 (RIPv2), RFC 2080 (RIPng) | https://en.wikipedia.org/wiki/Count-to-infinity_problem |
| 35 | OSPF بيختار الأسرع مش الأقصر / OSPF picks the fastest, not the shortest | RFC 2328 §16 (SPF calculation), §A.1 (cost) | https://en.wikipedia.org/wiki/Open_Shortest_Path_First |
| 36 | BGP: الإنترنت بيتكلم سياسة مش مسافات / BGP: the Internet speaks policy, not distance | RFC 4271 §9.1 (decision process), RFC 1930 (AS numbers) | https://en.wikipedia.org/wiki/Border_Gateway_Protocol |
| 37 | نفس الشبكة، ثلاث مصادر: مين يتصدّق؟ / One network, three sources: who is believed? | Cisco administrative distance values; RFC 1812 §5.2.4 | https://en.wikipedia.org/wiki/Administrative_distance |
| 38 | مسارين بنفس التكلفة: الاتنين شغالين / Two equal paths: use both | RFC 2991 / RFC 2992 (ECMP), RFC 793 (TCP reordering) | https://en.wikipedia.org/wiki/Equal-cost_multi-path_routing |
| 39 | حلقة توجيه: باكيت بيلفّ لحد ما يموت / A routing loop: a packet circles until it dies | RFC 791 (TTL), RFC 1812 §5.2.4.3 (loop prevention) | https://en.wikipedia.org/wiki/Routing_loop |
| 40 | بين ما تقع الوصلة وما يعرف الجميع / Between the link dying and everyone knowing | RFC 2328 §9 (hello/dead intervals), RFC 5880 (BFD) | https://en.wikipedia.org/wiki/Convergence_(routing) |
| 41 | هيدر TCP: عشرين بايت فيها كل القصة / The TCP header: twenty bytes that tell the whole story | RFC 9293 §3.1 (TCP header format), RFC 7323 (window scaling) | https://en.wikipedia.org/wiki/Transmission_Control_Protocol |
| 42 | المصافحة الثلاثية: قبل أي بيانات / The three-way handshake: before any data | RFC 9293 §3.5 (connection establishment), RFC 6528 (ISN generation) | https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Connection_establishment |
| 43 | الإغلاق أربع رسائل، وبعدها استنى / Closing takes four messages, then a wait | RFC 9293 §3.5 (connection termination), §3.5.2.13 (TIME-WAIT) | https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Connection_termination |
| 44 | النافذة بتزحف مع كل تأكيد / The window slides with every acknowledgement | RFC 9293 §3.4 (sliding window), RFC 7323 | https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Flow_control |
| 45 | يعيد إمتى؟ المؤقّت بيتعلّم من القياس / When to resend? The timer learns from measurements | RFC 6298 (computing TCP retransmission timer), RFC 1122 | https://en.wikipedia.org/wiki/Retransmission_timeout |
| 46 | تلات ACK مكررة = حزمة ضاعت / Three duplicate ACKs mean a packet is gone | RFC 5681 §3.2 (fast retransmit/fast recovery), RFC 6582 (NewReno) | https://en.wikipedia.org/wiki/TCP_congestion_control#Fast_retransmit |
| 47 | زوّد بالراحة، قلّل بسرعة: منشار AIMD / Climb gently, cut hard: the AIMD sawtooth | RFC 5681 §3.1 (AIMD), RFC 9438 (CUBIC) | https://en.wikipedia.org/wiki/Additive_increase/multiplicative_decrease |
| 48 | مين اللي بيوقف الإرسال: المستقبل ولا الشبكة؟ / Who stops the sender: the receiver or the network? | RFC 9293 §3.4 (flow control), RFC 5681 (congestion control) | https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Flow_control |
| 49 | ثمانية بايت وبس: UDP / Eight bytes and nothing else: UDP | RFC 768 (UDP), RFC 8085 (UDP usage guidelines) | https://en.wikipedia.org/wiki/User_Datagram_Protocol |
| 50 | الاتصال مش جهازين، هو خمس قيم / A connection is not two machines, it is five values | RFC 9293 §3.1, RFC 6335 (port registry), RFC 4787 (NAT behavioural requirements) | https://en.wikipedia.org/wiki/Port_(computer_networking) |
| 51 | خانة 16 بت مش كفاية للمسافات / Sixteen bits is not enough for long paths | RFC 7323 (window scale, timestamps), RFC 879 (MSS) | https://en.wikipedia.org/wiki/TCP_window_scale_option |
| 52 | لمّ الرسائل الصغيرة بيوحّش التأخير / Batching small writes makes latency worse | RFC 896 (Nagle), RFC 1122 §4.2.3.2 (delayed ACK) | https://en.wikipedia.org/wiki/Nagle%27s_algorithm |
| 53 | QUIC: نفس الضمانات فوق UDP / QUIC: the same guarantees, built on UDP | RFC 9000 (QUIC), RFC 9001 (TLS in QUIC), RFC 9114 (HTTP/3) | https://en.wikipedia.org/wiki/QUIC |
| 54 | نفس الشبكة، بروتوكولين، نتيجة مختلفة / Same network, two protocols, different outcome | RFC 9293, RFC 768, RFC 5681 | https://en.wikipedia.org/wiki/User_Datagram_Protocol#Comparison_of_UDP_and_TCP |
| 55 | مين يعرف عنوان example.com؟ / Who knows the address of example.com? | RFC 1034 / RFC 1035 (DNS), RFC 8499 (terminology) | https://en.wikipedia.org/wiki/Domain_Name_System |
| 56 | الاسم الواحد بيحمل أنواع مختلفة / One name carries several kinds of answer | RFC 1035 §3.2.2, RFC 3596 (AAAA), RFC 7208 (SPF), RFC 6844 (CAA) | https://en.wikipedia.org/wiki/List_of_DNS_record_types |
| 57 | TTL: الكاش بينفع، بس بيقدم / TTL: caching helps, but it goes stale | RFC 1035 §3.2.1 (TTL), RFC 2181 §8 | https://en.wikipedia.org/wiki/Time_to_live#DNS_records |
| 58 | DNS على UDP عنده سقف 512 بايت / DNS over UDP has a 512-byte ceiling | RFC 1035 §4.2.1 (512 bytes), RFC 6891 (EDNS0), RFC 7766 (DNS over TCP) | https://en.wikipedia.org/wiki/Domain_Name_System#DNS_over_TCP |
| 59 | أربع رسائل عشان تاخد عنوان / Four messages to get one address | RFC 2131 (DHCP), RFC 2132 (options) | https://en.wikipedia.org/wiki/Dynamic_Host_Configuration_Protocol |
| 60 | العنوان مستعار، والإيجار بيخلص / The address is borrowed and the lease expires | RFC 2131 §4.4.5 (T1/T2 timers), RFC 2132 | https://en.wikipedia.org/wiki/Dynamic_Host_Configuration_Protocol#DHCP_leasing |
| 61 | HTTP: طلب نصي ورد نصي / HTTP: a text request and a text reply | RFC 9110 (HTTP semantics), RFC 9112 (HTTP/1.1) | https://en.wikipedia.org/wiki/HTTP |
| 62 | تلاتة في واحد ولا واحد ورا التاني / Three at once, or one after another | RFC 9113 (HTTP/2), RFC 9114 (HTTP/3), RFC 7541 (HPACK) | https://en.wikipedia.org/wiki/HTTP/3 |
| 63 | إزاي اتصال مشفّر بيبدأ / How an encrypted connection begins | RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 5280 (certificates) | https://en.wikipedia.org/wiki/Transport_Layer_Security |
| 64 | الشهادة سلسلة ثقة مش ملف سحري / A certificate is a chain of trust, not a magic file | RFC 5280 (X.509), CA/Browser Forum baseline requirements | https://en.wikipedia.org/wiki/Public_key_certificate |
| 65 | ليه مش بنشفّر كل حاجة بالمفتاح العام؟ / Why not encrypt everything with the public key? | RFC 8446, NIST SP 800-57 (key sizes), RFC 8017 (RSA) | https://en.wikipedia.org/wiki/Public-key_cryptography |
| 66 | لو المفتاح اتسرق بعد سنة؟ / What if the key is stolen a year later? | RFC 8446 §1.2 (forward secrecy), RFC 8446 Appendix E.1 (0-RTT) | https://en.wikipedia.org/wiki/Forward_secrecy |
| 67 | مين ياخد الطلب الجاي؟ / Who takes the next request? | RFC 7230 (proxies), Kurose & Ross §2.2.5 | https://en.wikipedia.org/wiki/Load_balancing_(computing) |
| 68 | نفس العنوان في مكانين؟ أي كاست / The same address in two places? Anycast | RFC 4786 (anycast), RFC 7094 (architectural implications) | https://en.wikipedia.org/wiki/Anycast |
| 69 | وسيط في النص: مين بيستخدم مين / A middleman: who is proxying whom | RFC 9110 §7 (proxies), RFC 7239 (Forwarded header) | https://en.wikipedia.org/wiki/Proxy_server |
| 70 | HTTP بينسى، والكوكي بتفكّره / HTTP forgets, the cookie reminds it | RFC 6265 (cookies), RFC 6265bis (SameSite), OWASP session management | https://en.wikipedia.org/wiki/HTTP_cookie |
| 71 | خمسين جهاز بعنوان واحد / Fifty devices behind one address | RFC 3022 (NAT), RFC 4787 (NAT behavioural requirements) | https://en.wikipedia.org/wiki/Network_address_translation |
| 72 | إزاي اتنين ورا NAT بيتكلموا؟ / How two hosts behind NATs talk | RFC 5389 (STUN), RFC 5766 (TURN), RFC 8445 (ICE) | https://en.wikipedia.org/wiki/NAT_traversal |
| 73 | جدار ناري بيحتفظ بالحالة / A firewall that remembers | RFC 2979, NIST SP 800-41 (firewall guidelines) | https://en.wikipedia.org/wiki/Stateful_firewall |
| 74 | الترتيب بيفرق أكتر من القواعد / The order matters more than the rules | NIST SP 800-41 Rev.1 §2.3 (rule ordering) | https://en.wikipedia.org/wiki/Firewall_(computing)#First-match_rules |
| 75 | النفق بياكل من الحمولة / The tunnel eats into the payload | RFC 4301 (IPsec), RFC 4303 (ESP), WireGuard whitepaper | https://en.wikipedia.org/wiki/IPsec |
| 76 | VPN مش وكيل، والوكيل مش VPN / A VPN is not a proxy, and a proxy is not a VPN | RFC 4301 (IPsec), WireGuard whitepaper, RFC 9110 §7 (proxies) | https://en.wikipedia.org/wiki/Virtual_private_network |
| 77 | الواي فاي مش بيسمع التصادم، بيحاول يتجنّبه / Wi-Fi cannot hear collisions, so it avoids them | IEEE 802.11-2020 §10.3 (DCF, RTS/CTS) | https://en.wikipedia.org/wiki/Carrier-sense_multiple_access_with_collision_avoidance |
| 78 | ليه الشبكة بتضعف في العمارة / Why the network dies in a building | IEEE 802.11-2020 §17 (2.4 GHz), §19 (5 GHz) | https://en.wikipedia.org/wiki/List_of_WLAN_channels |
| 79 | كلمة السر مش بتتقال على الهوا / The password never crosses the air | IEEE 802.11i-2004 (WPA2), RFC 2898 (PBKDF2), WPA3 SAE | https://en.wikipedia.org/wiki/IEEE_802.11i-2004 |
| 80 | اتنين شبكات على كابل واحد / Two networks on one cable | IEEE 802.1Q-2018 §9 (tag format), §6 (VLAN membership) | https://en.wikipedia.org/wiki/IEEE_802.1Q |
| 81 | حلقة في السويتشات = كارثة / A loop between switches is a disaster | IEEE 802.1D (STP), IEEE 802.1w (RSTP) | https://en.wikipedia.org/wiki/Spanning_Tree_Protocol |
| 82 | عاصفة بث: الشبكة بتقتل نفسها / A broadcast storm: the network drowns itself | IEEE 802.1D §4 (forwarding), vendor storm-control behaviour | https://en.wikipedia.org/wiki/Broadcast_radiation |
| 83 | أربع كابلات، خط واحد منطقي / Four cables, one logical link | IEEE 802.1AX (link aggregation), IEEE 802.3ad | https://en.wikipedia.org/wiki/Link_aggregation |
| 84 | ping: أربع أرقام بتحكي القصة / ping: four numbers that tell the story | RFC 792 (ICMP), RFC 1122 §4.2.2 | https://en.wikipedia.org/wiki/Ping_(networking_utility) |
| 85 | فين المشكلة بالظبط على الطريق؟ / Where exactly on the path is the problem? | RFC 792 (ICMP), RFC 1393 (traceroute) | https://en.wikipedia.org/wiki/Traceroute |
| 86 | نفس العَرَض، تلات أعطال مختلفة / One symptom, three different faults | RFC 1122 §3.2.1 (address configuration), RFC 1918 | https://en.wikipedia.org/wiki/Troubleshooting |
| 87 | اقرأ الالتقاط قبل ما تخمّن / Read the capture before you guess | RFC 9293 (state machine), tcpdump/Wireshark documentation | https://en.wikipedia.org/wiki/Packet_analyzer |
| 88 | سرعة كويسة وتصادمات غريبة؟ الاتجاه المزدوج / Good speed and odd collisions? Check duplex | IEEE 802.3 §28-32 (autonegotiation), §3.2 (full duplex) | https://en.wikipedia.org/wiki/Duplex_mismatch |
| 89 | جهاز غريب على منفذك / A stranger on your port | IEEE 802.1D §7.9 (port security), Cisco port-security docs | https://en.wikipedia.org/wiki/MAC_flooding |
| 90 | الكابل مش سلك سحري / A cable is not a magic wire | IEEE 802.3 §40 (1000BASE-T limits), TIA-568 cabling standard | https://en.wikipedia.org/wiki/Category_6_cable |
| 91 | عنوان بـ128 بت / A 128-bit address | RFC 8200 (IPv6), RFC 5952 (text representation), RFC 4291 | https://www.rfc-editor.org/rfc/rfc5952 |
| 92 | مفيش بث في IPv6 / No broadcast in IPv6 | RFC 4861 (Neighbor Discovery), RFC 4443 (ICMPv6), RFC 4291 §2.7 | https://www.rfc-editor.org/rfc/rfc4861 |
| 93 | الجهاز بيعنون نفسه / The host addresses itself | RFC 4862 (SLAAC), RFC 7217 (stable opaque IIDs), RFC 8415 (DHCPv6) | https://www.rfc-editor.org/rfc/rfc4862 |
| 94 | الاتنين مع بعض / Both at once | RFC 6724 (address selection), RFC 6146 (NAT64), RFC 6147 (DNS64), RFC 8305 (Happy Eyeballs) | https://www.rfc-editor.org/rfc/rfc6146 |
| 95 | مين يستنى ومين يعدي / Who waits, who goes | RFC 2474 (DS field), RFC 2597 (AF), RFC 3246 (EF), RFC 3168 (ECN) | https://www.rfc-editor.org/rfc/rfc2474 |
| 96 | الطابور اللي بيخنق الشبكة / The queue that strangles | RFC 8290 (FQ-CoDel), RFC 2309 (AQM), RFC 1633 (integrated services background) | https://www.rfc-editor.org/rfc/rfc8290 |
| 97 | العقل فوق والجسم تحت / Brain above, body below | OpenFlow Switch Specification 1.5, RFC 7149 (SDN), RFC 6241 (NETCONF) | https://www.rfc-editor.org/rfc/rfc7149 |
| 98 | الانحراف الصامت / The silent drift | RFC 6241 (NETCONF), RFC 8342 (network management datastores), Ansible network modules | https://www.rfc-editor.org/rfc/rfc6241 |
| 99 | شبكة جوّه شبكة / A network inside a network | RFC 7348 (VXLAN), RFC 8926 (Geneve), RFC 2784 (GRE) | https://www.rfc-editor.org/rfc/rfc7348 |
| 100 | حزمة واحدة من أولها لآخرها / One packet, end to end | RFC 1035 (DNS), RFC 9293 (TCP), RFC 8446 (TLS 1.3), RFC 9110 (HTTP semantics), RFC 826 (ARP) | https://www.rfc-editor.org/rfc/rfc8446 |

## Simplifications

- Timers, table sizes and queue depths are shown at lab scale so a change is visible in a few seconds; the relative behaviour follows the standard, the absolute values do not.
- Stations draw a simplified packet or frame layout: real headers contain more fields than the ones drawn, and the drawn ones are the ones the station teaches.
- Where a standard leaves a value to the implementation (retransmission timers, ARP cache age, DHCP lease length), the station uses one common default and says so in the takeaway.
- Encapsulation sizes use the minimum Ethernet frame and the IPv4/IPv6 base headers; options, tags and extensions are counted only where the station is about them.
- Routing and switching states are simplified to a handful of devices; the algorithms (Dijkstra, split horizon, spanning tree) are the real ones.
