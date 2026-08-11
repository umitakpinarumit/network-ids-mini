"""
packet_sniffer.py

Ag Trafik Analiz ve Basit Saldiri Tespit Sistemi (Mini IDS) projesinin
paket yakalama (sniffing) katmanidir. Scapy araciligiyla arayuzden ham
paketleri dinler, Ethernet/IP/TCP/UDP/ICMP katmanlarini coz umler ve
her paketi standart bir veri yapisina (PacketInfo) donusturerek ust
katmandaki (ids_engine.py) analiz motoruna iletir.
"""

# Her paketin yakalandigi ani (timestamp) kaydetmek icin kullanilir;
# IDS tarafinda "zaman penceresi" hesaplarinin (orn. son 5 saniye) temelini olusturur.
import time

# Kod okunurlugunu ve tip guvenligini artirmak icin dataclass ve tip ipuclari kullanilir;
# hatali alan atamalarini erken (gelistirme asamasinda) yakalamaya yardimci olur.
from dataclasses import dataclass
from typing import Callable, Optional

# Scapy; ham ag arayuzunden paket okuma (sniff) ve protokol katmanlarini
# ayristirma (Ether/IP/TCP/UDP/ICMP) islevlerini saglayan kutuphanedir.
from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, Raw


# @dataclass; sabit sema ile paket ozetini tasimak icin kullanilir, boylece
# IDS motoru scapy'nin kendi paket nesnesine degil sade bir veri yapisina baglidir.
@dataclass
class PacketInfo:
    # Paketin yakalandigi Unix zaman damgasi; SYN flood / port tarama
    # kurallarinda "kac saniyede kac paket" hesabini yapabilmek icin gereklidir.
    timestamp: float

    # Kaynak IP adresi; saldirganin/istemcinin kim oldugunu tespit etmek
    # ve IDS'te IP bazli sayaç tutabilmek icin zorunludur.
    src_ip: Optional[str]

    # Hedef IP adresi; hangi sistemin hedef alindigini gormek icin tutulur.
    dst_ip: Optional[str]

    # Kaynak port; servis/istemci tarafini ayirt etmek ve anormal port
    # kullanimlarini (orn. cok yuksek gecici portlar) izlemek icin tutulur.
    src_port: Optional[int]

    # Hedef port; port tarama tespitinde "farkli hedef portlar" kumesini
    # olusturmak icin en kritik alandir.
    dst_port: Optional[int]

    # Ust katman protokolu (TCP/UDP/ICMP/OTHER); farkli saldiri turlerini
    # (SYN flood -> TCP, ICMP flood -> ICMP) protokole gore siniflandirmak icin kullanilir.
    protocol: str

    # Payload (veri) boyutu byte cinsinden; anormal derecede kucuk/buyuk
    # paketler (orn. bos SYN paketleri) davranissal analizde ipucu verir.
    payload_size: int

    # TCP bayraklarinin okunabilir hali (orn. "SYN", "SYN,ACK", "FIN,ACK");
    # SYN flood ve port tarama kurallari dogrudan bu alana bakar.
    tcp_flags: Optional[str]

    # Paketin toplam (Ethernet dahil) uzunlugu; genel trafik hacmi
    # istatistikleri ve loglama icin faydali bir referans degerdir.
    packet_length: int


class PacketSniffer:
    """Canli ag arayuzunden paket yakalayan ve coz umleyen sinif."""

    # __init__; sniffer'in hangi arayuzde, kac paket, hangi BPF filtresiyle
    # calisacagini ve her paket coz umlendiginde cagrilacak callback'i tanimlar.
    def __init__(
        self,
        interface: Optional[str] = None,
        packet_count: int = 0,
        bpf_filter: Optional[str] = None,
        on_packet: Optional[Callable[[PacketInfo], None]] = None,
    ) -> None:
        # Dinlenecek ag arayuzu (orn. "eth0", "Wi-Fi"); None ise Scapy
        # varsayilan arayuzu secer, bu esneklik farkli ortamlarda calismayi kolaylastirir.
        self.interface = interface

        # Kac paket yakalanacagi; 0 verilirse Scapy sinirsiz (Ctrl+C ile durana kadar) dinler.
        self.packet_count = packet_count

        # BPF (Berkeley Packet Filter) sozdizimi ile trafigi kaynakta filtrelemek,
        # gereksiz paketleri isleme sokmayarak performansi ve odaklanmayi artirir.
        self.bpf_filter = bpf_filter

        # Her coz umlenen paket icin disariya (main.py / IDS) haber verecek callback;
        # sniffer'i analiz mantigindan ayirarak modulerligi saglar.
        self.on_packet = on_packet

        # Yakalanan tum paketlerin bellekte tutuldugu liste; sonradan rapor/istatistik
        # cikarmak veya callback verilmediginde veriye erisebilmek icin kullanilir.
        self.captured_packets: list[PacketInfo] = []

    # _extract_tcp_flags; scapy'nin bit bayrak degerini insan tarafindan
    # okunabilir "SYN,ACK" gibi bir metne cevirir; IDS kurallari bu metni parse eder.
    @staticmethod
    def _extract_tcp_flags(tcp_layer: TCP) -> str:
        # TCP.sprintf ile bayrak alanini sembolik stringe cevirmek, ham bit
        # maskesiyle ugrasmaktan cok daha az hataya acik ve okunakli bir yontemdir.
        return tcp_layer.sprintf("%TCP.flags%")

    # _process_packet; scapy sniff() tarafindan her paket yakalandiginda
    # otomatik cagrilan "prn" callback fonksiyonudur; tum coz umleme burada yapilir.
    def _process_packet(self, packet) -> None:
        # Ethernet katmani yoksa (orn. loopback arayuzu) paketi yine de
        # islemeye devam edebilmek icin varlik kontrolu yapilir, hata firlatilmaz.
        if not packet.haslayer(IP):
            # IP katmani olmayan paketler (orn. saf ARP) bu IDS'in kapsami disi
            # oldugundan (IP tabanli kurallar kuruyoruz) sessizce atlanir.
            return

        # IP katmanini cikartiyoruz; kaynak/hedef adres bilgisi buradan gelir.
        ip_layer = packet[IP]

        # Varsayilan degerler; TCP/UDP olmayan (orn. ICMP) paketlerde port
        # ve bayrak bilgisi anlamli olmadigindan None birakilir.
        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        tcp_flags: Optional[str] = None
        protocol = "OTHER"

        # TCP katmani varsa; port ve bayrak bilgisini cikartip protokolu
        # "TCP" olarak isaretliyoruz, cunku SYN flood tespiti sadece TCP'de anlamlidir.
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            protocol = "TCP"
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            tcp_flags = self._extract_tcp_flags(tcp_layer)

        # UDP katmani varsa; port bilgisini cikartiyoruz, UDP tabanli tarama/flood
        # senaryolarinda (orn. DNS amplification) bu bilgi ileride kural eklemeye yarar.
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            protocol = "UDP"
            src_port = udp_layer.sport
            dst_port = udp_layer.dport

        # ICMP katmani varsa; port kavrami olmadigindan protokolu isaretlemek yeterlidir,
        # ICMP flood/ping sweep gibi saldirilar bu protokol uzerinden ayirt edilir.
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        # Raw katmanindaki veri, uygulama katmani payload'unu temsil eder;
        # boyutu buyuklugu anormal trafik hacmi analizinde kullanilabilir.
        payload_size = len(packet[Raw].load) if packet.haslayer(Raw) else 0

        # PacketInfo nesnesi; tum coz umlenmis alanlari tek, sabit bir sozlesme
        # (contract) altinda toplayarak IDS motorunun scapy'den bagimsiz calismasini saglar.
        info = PacketInfo(
            timestamp=time.time(),
            src_ip=ip_layer.src,
            dst_ip=ip_layer.dst,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            payload_size=payload_size,
            tcp_flags=tcp_flags,
            packet_length=len(packet),
        )

        # Yakalanan paketi bellek listesine ekliyoruz; boylece callback
        # verilmese dahi sonradan analiz/rapor icin veri kaybolmuyor.
        self.captured_packets.append(info)

        # Callback tanimliysa (genelde IDS motorunun process_packet fonksiyonu)
        # paketi aninda (near real-time) ust katmana iletiyoruz.
        if self.on_packet is not None:
            self.on_packet(info)

    # start; gercek sniffing islemini baslatan metottur; tum parametreler
    # Scapy'nin sniff() fonksiyonuna aktarilir.
    def start(self) -> None:
        # sniff(); belirtilen arayuzde (iface), BPF filtresiyle (filter),
        # istenen sayida (count=0 -> sinirsiz) paket yakalar ve her paket icin prn cagrilir.
        sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            count=self.packet_count,
            prn=self._process_packet,
            store=False,  # store=False; scapy'nin kendi ic listesini tutmasini engelleyip bellek tasarrufu saglar.
        )
