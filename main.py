"""
main.py

Ag Trafik Analiz ve Basit Saldiri Tespit Sistemi (Mini IDS) projesinin
CLI (komut satiri) giris noktasi. Kullanicidan arayuz, paket sayisi,
BPF filtresi ve IDS modu parametrelerini alir; packet_sniffer.py ve
ids_engine.py modullerini birbirine baglayarak sistemi calistirir.

Ornek kullanim:
    python main.py --interface "Wi-Fi" --count 100 --filter "tcp" --ids
    python main.py -i eth0 -c 0 -f "icmp"
"""

# Komut satiri argumanlarini (--interface, --count, --filter, --ids) ayristirmak
# icin standart kutuphanenin argparse modulu kullanilir; harici bagimlilik gerektirmez.
import argparse

# Uyari/bilgi mesajlarini seviyeli ve zaman damgali bicimde ekrana basmak
# icin loglama altyapisini burada merkezi olarak yapilandiriyoruz.
import logging

# Program Ctrl+C (SIGINT) ile durdurulmak istendiginde temiz cikis yapabilmek
# ve program sonunda ozet istatistik gosterebilmek icin sys kullanilir.
import sys

# PacketSniffer ve PacketInfo; yakalama/coz umleme katmanindan gelen sinif ve veri tipi.
from packet_sniffer import PacketSniffer, PacketInfo

# IDSEngine; kural tabanli SYN flood / port tarama tespiti yapan analiz katmani.
from ids_engine import IDSEngine


# parse_arguments; CLI parametrelerini tanimlayan ve dogrulayan fonksiyondur;
# main() fonksiyonunu sade tutmak icin ayri bir fonksiyona cikartilmistir.
def parse_arguments() -> argparse.Namespace:
    # ArgumentParser; --help ciktisini otomatik uretir ve hatali kullanimda
    # anlasilir hata mesaji vererek kullanici deneyimini iyilestirir.
    parser = argparse.ArgumentParser(
        description="Ag Trafik Analiz ve Basit Saldiri Tespit Sistemi (Mini IDS)"
    )

    # --interface/-i; hangi ag arayuzunun dinlenecegini belirtir (orn. "eth0", "Wi-Fi");
    # verilmezse Scapy'nin varsayilan arayuzu kullanilacaktir.
    parser.add_argument(
        "-i",
        "--interface",
        type=str,
        default=None,
        help="Dinlenecek ag arayuzu (orn. eth0, Wi-Fi). Belirtilmezse varsayilan arayuz kullanilir.",
    )

    # --count/-c; kac paket yakalanacagini belirtir; 0 = Ctrl+C ile durana kadar sinirsiz dinleme,
    # bu esneklik hem hizli test hem de uzun sureli izleme senaryolarini destekler.
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Yakalanacak paket sayisi (0 = sinirsiz, Ctrl+C ile durana kadar).",
    )

    # --filter/-f; BPF (Berkeley Packet Filter) sozdizimiyle trafigi kaynakta
    # sinirlamak icin kullanilir (orn. "tcp", "icmp", "udp port 53"), performans ve odak saglar.
    parser.add_argument(
        "-f",
        "--filter",
        type=str,
        default=None,
        help='BPF filtre ifadesi (orn. "tcp", "icmp", "udp port 53").',
    )

    # --ids; bu bayrak (flag) verildiginde IDSEngine devreye girer; verilmezse
    # sistem sadece pasif bir paket dinleyici/goruntuleyici olarak calisir.
    parser.add_argument(
        "--ids",
        action="store_true",
        help="Kural tabanli IDS analizini (SYN flood / port tarama tespiti) aktif eder.",
    )

    # --syn-threshold; SYN flood esigini kullanicinin agina gore ayarlayabilmesi
    # icin disariya aciyoruz, sabit kodlanmis deger her ortamda uygun olmayabilir.
    parser.add_argument(
        "--syn-threshold",
        type=int,
        default=20,
        help="SYN flood tespiti icin zaman penceresindeki esik SYN paket sayisi (varsayilan: 20).",
    )

    # --port-scan-threshold; port tarama esigini kullanicinin ayarlayabilmesi
    # icin parametrelestiriyoruz; boylece agin normal davranisina gore ince ayar yapilabilir.
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=15,
        help="Port tarama tespiti icin zaman penceresindeki esik farkli port sayisi (varsayilan: 15).",
    )

    # parse_args(); yukarida tanimlanan tum argumanlari sys.argv'den okuyup
    # dogrulayarak bir Namespace nesnesi olarak dondurur.
    return parser.parse_args()


# configure_logging; loglama formatini ve seviyesini merkezi olarak ayarlar;
# hem sniffer/ids modullerinin hem de main.py'nin ayni bicimde log basmasini saglar.
def configure_logging() -> None:
    # basicConfig; zaman damgasi + seviye + mesaj formatinda, INFO ve uzeri
    # seviyedeki tum kayitlarin konsola yazilmasini saglar (WARNING alarmlari dahil).
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


# format_packet_line; her yakalanan paketi tek satirlik okunabilir ozet
# olarak ekrana basmak icin kullanilan yardimci fonksiyondur.
def format_packet_line(packet: PacketInfo) -> str:
    # Port bilgisi olmayan protokollerde (orn. ICMP) "-" gostererek
    # sabit ve hizali bir cikti formati elde ediyoruz.
    src_port = packet.src_port if packet.src_port is not None else "-"
    dst_port = packet.dst_port if packet.dst_port is not None else "-"

    # TCP bayragi olmayan paketlerde bos alan yerine "-" gostererek
    # okunabilirligi koruyoruz.
    flags = packet.tcp_flags if packet.tcp_flags else "-"

    # f-string ile tek satirlik, hizali ozet dondururuz; boylece canli
    # trafik akisi terminalde takip edilebilir olur.
    return (
        f"{packet.protocol:<5} {packet.src_ip}:{src_port} -> "
        f"{packet.dst_ip}:{dst_port} | flags={flags} | "
        f"payload={packet.payload_size}B | len={packet.packet_length}B"
    )


# main; programin orkestrasyon fonksiyonu. CLI argumanlarini okur, sniffer ve
# (istenirse) IDS motorunu olusturup birbirine baglar ve dinlemeyi baslatir.
def main() -> None:
    # Loglama altyapisini en bastan kuruyoruz ki ilerideki tum modullerin
    # ürettigi loglar tutarli bicimde gorunsun.
    configure_logging()

    # Bu modulun kendi bilgi mesajlari icin ayri bir logger olusturuyoruz;
    # "ids_engine" logger'indan ayirt edilebilmesi icin isim veriyoruz.
    logger = logging.getLogger("main")

    # Kullanicinin girdigi CLI parametrelerini okuyoruz.
    args = parse_arguments()

    # --ids bayragina gore IDSEngine'i sadece gerektiginde olusturuyoruz;
    # kullanilmayacak bir nesneyi bosuna ayaga kaldirmamak kaynak tasarrufu saglar.
    ids_engine = None
    if args.ids:
        # Kullanicinin CLI'dan verdigi esik degerleriyle IDS motorunu
        # ozellestirilmis sekilde baslatiyoruz.
        ids_engine = IDSEngine(
            syn_threshold=args.syn_threshold,
            port_scan_threshold=args.port_scan_threshold,
        )
        logger.info("IDS modu aktif: SYN flood ve port tarama tespiti calisiyor.")

    # on_packet; her paket yakalandiginda cagrilacak fonksiyon. Once paketi
    # ekrana ozetler, ardindan (aktifse) IDS motoruna analiz icin iletir.
    def on_packet(packet: PacketInfo) -> None:
        # Yakalanan her paketi tek satir halinde konsola yazdiriyoruz;
        # bu, canli trafigi gozlemleyebilmek icin en temel geri bildirimdir.
        print(format_packet_line(packet))

        # IDS aktifse paketi analiz motoruna gonderiyoruz; boylece paket
        # akisi kesintisiz sekilde hem goruntuleniyor hem de denetleniyor.
        if ids_engine is not None:
            ids_engine.process_packet(packet)

    # PacketSniffer nesnesini CLI'dan gelen parametrelerle (arayuz, sayi,
    # filtre) ve yukarida tanimladigimiz callback ile olusturuyoruz.
    sniffer = PacketSniffer(
        interface=args.interface,
        packet_count=args.count,
        bpf_filter=args.filter,
        on_packet=on_packet,
    )

    # Kullaniciya hangi ayarlarla baslandigini bildiriyoruz; sorun giderme
    # (troubleshooting) sirasinda hangi parametrelerin kullanildigini gormek onemlidir.
    logger.info(
        "Dinleme basliyor -> arayuz=%s, filtre=%s, paket_sayisi=%s",
        args.interface or "(varsayilan)",
        args.filter or "(yok)",
        args.count if args.count > 0 else "(sinirsiz)",
    )

    # try/except; sniff() blocking (bloklayan) bir cagri oldugundan kullanici
    # Ctrl+C bastiginda KeyboardInterrupt yakalanip programin duzgunce sonlanmasi saglanir.
    try:
        # Asil dinleme islemini baslatiyoruz; bu satir, count'a ulasilana ya
        # da kullanici durdurana kadar akisi bloklar.
        sniffer.start()
    except KeyboardInterrupt:
        # Kullanici Ctrl+C ile durdurdugunda hata izini (traceback) gostermek
        # yerine temiz bir bilgilendirme mesaji vererek programi sonlandiriyoruz.
        logger.info("Kullanici tarafindan durduruldu (Ctrl+C).")
    except PermissionError:
        # Ham soket erisimi genelde yonetici/root yetkisi gerektirir; bu hatayi
        # ozel olarak yakalayip kullaniciya net bir cozum onerisi sunuyoruz.
        logger.error(
            "Yetki hatasi: Paket yakalama icin yonetici/root yetkisiyle calistirin "
            "(Windows'ta 'Yonetici olarak calistir', Linux'ta 'sudo')."
        )
        sys.exit(1)

    # Dinleme bittiginde toplam kac paket yakalandigini raporluyoruz;
    # bu, kullaniciya oturumun ozetini vererek geri bildirim saglar.
    logger.info("Dinleme tamamlandi. Toplam yakalanan paket: %d", len(sniffer.captured_packets))


# __name__ == "__main__"; bu dosya dogrudan calistirildiginda main()
# fonksiyonunu tetikler, baska bir modulden import edildiginde ise tetiklemez.
if __name__ == "__main__":
    main()
