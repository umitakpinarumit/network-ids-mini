"""
ids_engine.py

Kural tabanli basit bir Saldiri Tespit Sistemi (IDS) motoru. packet_sniffer.py
tarafindan uretilen PacketInfo nesnelerini sirayla alir ve iki temel kurala
gore degerlendirir:

1) SYN Flood / DoS: Belirli bir zaman penceresinde ayni kaynak IP'den
   gelen asiri sayida TCP SYN paketi.
2) Port Tarama (Port Scan): Belirli bir zaman penceresinde ayni kaynak
   IP'nin, ayni hedefte farkli sayida porta istek gondermesi.
"""

# Zaman penceresi hesaplarinda "su an" bilgisini almak ve eski kayitlari
# elemek (temizlemek) icin kullanilir.
import time

# Loglama; print() yerine seviyeli (INFO/WARNING) ve zaman damgali kayit
# tutmak icin kullanilir, boylece uyarilar bir dosyaya da yonlendirilebilir.
import logging

# deque; sabit boyutlu olmayan ama basindan hizlica eski elemanlari
# atabildigimiz (O(1) popleft) bir kuyruk yapisidir, zaman penceresi icin idealdir.
from collections import defaultdict, deque

# Tip ipuclari; fonksiyon imzalarini netlestirip IDE/okuyucu icin kod
# akisini kolaylastirmak amaciyla kullanilir.
from typing import Deque, Dict, Set

# packet_sniffer modulunden PacketInfo tipini import ediyoruz; IDS motoru
# dogrudan scapy'ye degil, sniffer'in urettigi sade veri yapisina bagimli.
from packet_sniffer import PacketInfo

# Modul seviyesinde logger; main.py bu logger'in seviyesini/handler'ini
# merkezi olarak yapilandirabilir (orn. dosyaya da yazdirmak icin).
logger = logging.getLogger("ids_engine")


class IDSEngine:
    """SYN Flood ve Port Tarama tespiti yapan kural tabanli IDS sinifi."""

    # __init__; her iki kural icin de esik (threshold) ve zaman penceresi
    # (window) degerlerini disaridan konfigure edilebilir yapiyoruz.
    def __init__(
        self,
        syn_threshold: int = 20,
        syn_window_seconds: float = 5.0,
        port_scan_threshold: int = 15,
        port_scan_window_seconds: float = 5.0,
    ) -> None:
        # SYN flood esigi; bu sayidan fazla SYN paketi ayni pencerede
        # gelirse alarm uretilir; gercek dunyada agin normal trafigine gore ayarlanir.
        self.syn_threshold = syn_threshold

        # SYN sayaclarinin "unutulma" suresi (saniye); cok eski paketleri
        # sayima dahil etmemek icin kullanilir, aksi halde yanlis pozitif artar.
        self.syn_window_seconds = syn_window_seconds

        # Port tarama esigi; ayni pencerede kac FARKLI porta erisim
        # denendiginde tarama olarak isaretlenecegini belirler.
        self.port_scan_threshold = port_scan_threshold

        # Port tarama zaman penceresi; hizli/sirali port denemelerini
        # (klasik nmap davranisi) yakalamak icin kisa tutulur.
        self.port_scan_window_seconds = port_scan_window_seconds

        # src_ip -> SYN paketlerinin geldigi zaman damgalari kuyrugu;
        # her yeni SYN geldiginde pencereye gore eskiler atilip sayim yapilir.
        self._syn_timestamps: Dict[str, Deque[float]] = defaultdict(deque)

        # src_ip -> (timestamp, dst_port) kuyrugu; port taramasinda hem
        # "hangi portlar" hem de "ne zaman" bilgisine ihtiyac oldugu icin ikili tutulur.
        self._port_attempts: Dict[str, Deque[tuple]] = defaultdict(deque)

        # src_ip -> zaten "SYN flood" alarmi verilmis mi bilgisini tutar;
        # ayni saldiri icin her paket basina tekrar tekrar log basmamak (spam onleme) icindir.
        self._syn_alerted: Set[str] = set()

        # src_ip -> zaten "port tarama" alarmi verilmis mi bilgisini tutar;
        # ayni mantikla tekrarli uyari kirliligini engellemek icin kullanilir.
        self._port_scan_alerted: Set[str] = set()

    # process_packet; sniffer'dan gelen her paket icin cagrilir ve ilgili
    # kurallari (SYN flood, port scan) sirayla calistirir.
    def process_packet(self, packet: PacketInfo) -> None:
        # Kaynak IP bilgisi yoksa (teorik olarak IP katmani zorunlu tutuldugu
        # icin bu durum olusmaz) guvenlik amaciyla erken cikilir.
        if packet.src_ip is None:
            return

        # SYN flood kurali yalnizca TCP protokolunde ve bayrak bilgisi
        # mevcutken anlamli oldugundan once bu on kosul kontrol edilir.
        if packet.protocol == "TCP" and packet.tcp_flags:
            self._check_syn_flood(packet)

        # Port tarama kurali, hedef port bilgisi olan her TCP/UDP paketinde
        # calistirilir; boylece hem TCP hem UDP taramalari yakalanabilir.
        if packet.dst_port is not None:
            self._check_port_scan(packet)

    # _check_syn_flood; ayni kaynaktan gelen SYN paketlerini zaman
    # penceresinde sayar ve esik asilirsa alarm uretir.
    def _check_syn_flood(self, packet: PacketInfo) -> None:
        # Sadece "SYN" bayragini (ACK olmadan) tasiyan paketleri sayiyoruz;
        # cunku klasik SYN flood saldirisinda istemci el sikismayi tamamlamaz.
        if "S" not in packet.tcp_flags or "A" in packet.tcp_flags:
            return

        # Bu kaynak IP'ye ait SYN zaman damgalari kuyrugunu aliyoruz;
        # defaultdict sayesinde ilk gorulen IP icin otomatik bos deque olusur.
        timestamps = self._syn_timestamps[packet.src_ip]

        # Yeni SYN paketinin zaman damgasini kuyrugun sonuna ekliyoruz.
        timestamps.append(packet.timestamp)

        # Pencere disina (cok eski) dusen zaman damgalarini basindan atiyoruz;
        # boylece kuyruk her zaman "son N saniyedeki" SYN sayisini temsil eder.
        while timestamps and packet.timestamp - timestamps[0] > self.syn_window_seconds:
            timestamps.popleft()

        # Pencere icindeki SYN sayisi esigi asiyorsa ve bu IP icin daha once
        # alarm verilmediyse (spam onleme) uyari logu uretiyoruz.
        if len(timestamps) >= self.syn_threshold and packet.src_ip not in self._syn_alerted:
            # Alarm verildi bilgisini isaretliyoruz; ayni saldiri suresince
            # her yeni SYN paketinde tekrar log basilmasini engelliyoruz.
            self._syn_alerted.add(packet.src_ip)

            # logger.warning; bu seviyenin secilmesinin nedeni, SYN flood'un
            # kritik ama sistem kesintisine yol acmayabilecek bir güvenlik olayi olmasidir.
            logger.warning(
                "[SYN FLOOD] Kaynak IP=%s, son %.1f saniyede %d SYN paketi "
                "(esik=%d) -> Olasi DoS saldirisi.",
                packet.src_ip,
                self.syn_window_seconds,
                len(timestamps),
                self.syn_threshold,
            )

    # _check_port_scan; ayni kaynagin zaman penceresi icinde kac farkli
    # hedef porta eristigini takip ederek port tarama davranisini yakalar.
    def _check_port_scan(self, packet: PacketInfo) -> None:
        # Bu kaynak IP'ye ait (zaman, port) kayitlarinin kuyrugunu aliyoruz.
        attempts = self._port_attempts[packet.src_ip]

        # Yeni denemeyi (zaman damgasi, hedef port) olarak kuyruga ekliyoruz;
        # port bilgisini de tuttugumuz icin sonradan "farkli port sayisi" hesaplanabilir.
        attempts.append((packet.timestamp, packet.dst_port))

        # Pencere disina dusen eski denemeleri temizliyoruz; aksi halde
        # uzun sureli normal trafik yanlislikla tarama gibi gorunebilir.
        while attempts and packet.timestamp - attempts[0][0] > self.port_scan_window_seconds:
            attempts.popleft()

        # Kuyrukta kalan (pencere icindeki) denemelerden BENZERSIZ hedef
        # port kumesini cikartiyoruz; port tarama tanimi "farkli" porta erisimdir.
        distinct_ports: Set[int] = {port for _, port in attempts}

        # Farkli port sayisi esigi asiyorsa ve bu IP icin daha once alarm
        # verilmediyse (spam onleme) port tarama uyarisi uretiyoruz.
        if len(distinct_ports) >= self.port_scan_threshold and packet.src_ip not in self._port_scan_alerted:
            # Tekrarli loglamayi engellemek icin bu IP'yi isaretli hale getiriyoruz.
            self._port_scan_alerted.add(packet.src_ip)

            # logger.warning; port taramasi genelde bir saldirinin kesif
            # (reconnaissance) asamasi oldugundan erken uyari vermek onemlidir.
            logger.warning(
                "[PORT SCAN] Kaynak IP=%s, son %.1f saniyede %d farkli porta "
                "erisim denemesi (esik=%d) -> Olasi port tarama saldirisi.",
                packet.src_ip,
                self.port_scan_window_seconds,
                len(distinct_ports),
                self.port_scan_threshold,
            )

    # reset_alerts; ayni IP icin ileride tekrar alarm uretebilmek amaciyla
    # (orn. periyodik olarak veya test senaryolarinda) isaretleri temizler.
    def reset_alerts(self) -> None:
        # SYN flood alarm isaretlerini temizliyoruz; boyleceayni IP yeniden
        # esigi asarsa tekrar bilgilendirme yapilabilir.
        self._syn_alerted.clear()

        # Port tarama alarm isaretlerini temizliyoruz; ayni mantikla
        # tekrarlanan taramalarin da raporlanabilmesini saglar.
        self._port_scan_alerted.clear()
