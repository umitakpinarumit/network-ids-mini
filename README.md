# Network-IDS-Mini — Ağ Trafik Analiz ve Basit Saldırı Tespit Sistemi

> **Network Packet Sniffer & Mini IDS** | Python 3 · Scapy · Kural Tabanlı Anomali Tespiti

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python)](https://python.org)
[![Scapy](https://img.shields.io/badge/Scapy-2.5%2B-orange)](https://scapy.net)
[![License](https://img.shields.io/badge/Lisans-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)]()

---

## İçindekiler

1. [Proje Özeti](#1-proje-özeti)
2. [Mimari Yapı](#2-mimari-yapı)
3. [IDS Kuralları — Tespit Mantığı](#3-ids-kuralları--tespit-mantığı)
4. [Kurulum](#4-kurulum)
5. [Kullanım](#5-kullanım)
6. [CLI Parametreleri](#6-cli-parametreleri)
7. [Örnek Çıktı](#7-örnek-çıktı)
8. [Test Senaryoları](#8-test-senaryoları)
9. [Bilinen Sınırlamalar ve Geliştirme Fikirleri](#9-bilinen-sınırlamalar-ve-geliştirme-fikirleri)
10. [Staj Defteri Notu — 4. Hafta](#10-staj-defteri-notu--4-hafta)
11. [Yasal Uyarı](#11-yasal-uyarı)

---

## 1. Proje Özeti

**Network-IDS-Mini**, bir ağ arayüzündeki canlı trafiği yakalayıp katman katman
(Ethernet → IP → TCP/UDP/ICMP) çözümleyen ve kural tabanlı basit bir saldırı
tespit motoruyla bu trafiği analiz eden, öğretici amaçlı modüler bir araçtır.

Araç üç bağımsız katmandan oluşur:

| Katman | Sorumluluk | Modül |
|---|---|---|
| Yakalama (Sniffing) | Ham paketleri dinleme ve protokol çözümleme | `packet_sniffer.py` |
| Analiz (Detection) | Zaman pencereli kural tabanlı anomali tespiti | `ids_engine.py` |
| Orkestrasyon (CLI) | Parametre yönetimi ve katmanları birbirine bağlama | `main.py` |

**Tek üçüncü taraf bağımlılık:** [`scapy`](https://scapy.net) (ham soket erişimi ve
protokol ayrıştırma için). Diğer her şey Python standart kütüphanesindendir:
`argparse`, `logging`, `dataclasses`, `collections`, `time`.

---

## 2. Mimari Yapı

### 2.1 Modül Diyagramı

```
┌──────────────────────────────────────────────────────────────────────┐
│                              main.py                                 │
│              (CLI Arayüzü + Orkestrasyon + Konsol Çıktısı)          │
│                                                                        │
│   argparse → PacketSniffer(...) → on_packet() → IDSEngine.process()  │
└───────────────────────────┬────────────────────────┬─────────────────┘
                             │                        │
              ┌──────────────▼───────────┐  ┌─────────▼──────────────┐
              │    packet_sniffer.py     │  │     ids_engine.py      │
              │  ┌─────────────────────┐ │  │ ┌─────────────────────┐│
              │  │   PacketSniffer     │ │  │ │     IDSEngine       ││
              │  │                     │ │  │ │                     ││
              │  │ start()             │ │  │ │ process_packet()    ││
              │  │ _process_packet()   │ │  │ │ _check_syn_flood()  ││
              │  │ _extract_tcp_flags()│ │  │ │ _check_port_scan()  ││
              │  └─────────────────────┘ │  │ │ reset_alerts()      ││
              │  ┌─────────────────────┐ │  │ └─────────────────────┘│
              │  │    PacketInfo       │─┼──┼─▶  (girdi veri tipi)   │
              │  │    (dataclass)      │ │  │                        │
              │  └─────────────────────┘ │  └────────────────────────┘
              └───────────────────────────┘
                        ↓
              scapy.sniff() → Ether / IP / TCP / UDP / ICMP / Raw
```

### 2.2 Veri Akışı

```
Ağ Arayüzü (NIC)
      │  (ham paket)
      ▼
[1] scapy.sniff(iface, filter, count, prn=_process_packet)
      │
      ▼
[2] Katman çözümleme: IP → (TCP | UDP | ICMP) → Raw
      │
      ▼
[3] PacketInfo nesnesi oluşturulur
      (timestamp, src/dst ip, src/dst port, protocol,
       payload_size, tcp_flags, packet_length)
      │
      ├──▶ [4a] main.py: tek satırlık konsol özeti basılır
      │
      └──▶ [4b] (--ids aktifse) IDSEngine.process_packet(info)
                     │
                     ├─▶ _check_syn_flood()   → SYN zaman penceresi
                     └─▶ _check_port_scan()   → farklı port kümesi
                                │
                                ▼
                     Eşik aşıldı mı? → logger.warning(ALARM)
```

### 2.3 `PacketInfo` — Katmanlar Arası Sözleşme

`ids_engine.py`, Scapy'nin kendi paket nesnelerine değil, `packet_sniffer.py`
içinde tanımlanan sabit şemalı `PacketInfo` dataclass'ına bağımlıdır. Bu ayrım,
analiz motorunu yakalama teknolojisinden (Scapy) bağımsızlaştırır — istenirse
sniffer ileride `pyshark` veya ham `socket` tabanlı bir uygulamayla
değiştirilebilir, `IDSEngine` hiç değişmeden çalışmaya devam eder.

| Alan | Tip | Açıklama |
|---|---|---|
| `timestamp` | `float` | Paketin yakalandığı Unix zamanı |
| `src_ip` / `dst_ip` | `str` | Kaynak / hedef IP adresi |
| `src_port` / `dst_port` | `int \| None` | Kaynak / hedef port (ICMP'de `None`) |
| `protocol` | `str` | `"TCP"`, `"UDP"`, `"ICMP"` veya `"OTHER"` |
| `payload_size` | `int` | Uygulama katmanı veri boyutu (byte) |
| `tcp_flags` | `str \| None` | Örn. `"S"`, `"SA"`, `"FA"` (yalnızca TCP'de) |
| `packet_length` | `int` | Paketin toplam (Ethernet dahil) uzunluğu |

---

## 3. IDS Kuralları — Tespit Mantığı

Motor, kayan zaman penceresi (*sliding time window*) yaklaşımıyla çalışan
`collections.deque` yapıları üzerine kuruludur: her kaynak IP için ayrı bir
kuyruk tutulur, pencere dışına düşen (eskiyen) kayıtlar sürekli temizlenir.

### 3.1 SYN Flood / DoS Tespiti

* **Mantık:** TCP üç yönlü el sıkışmasında istemci `SYN` gönderir, sunucu
  `SYN-ACK` ile yanıtlar. Bir SYN flood saldırısında saldırgan el sıkışmayı
  hiç tamamlamadan (çoğu zaman sahte kaynak IP'lerle) art arda `SYN`
  paketleri gönderir ve sunucunun yarı açık bağlantı tablosunu doldurur.
* **Kural:** Aynı kaynak IP'den, `syn_window_seconds` (varsayılan 5 sn)
  içinde `syn_threshold` (varsayılan 20) adetten fazla **saf SYN**
  (`"S" in flags and "A" not in flags`) paketi gelirse alarm üretilir.
* **Spam önleme:** Aynı IP için alarm bir kez üretildikten sonra, o pencere
  aktif olduğu sürece tekrar loglanmaz (`_syn_alerted` kümesi).

### 3.2 Port Tarama (Port Scan) Tespiti

* **Mantık:** Keşif (reconnaissance) amacıyla yapılan port taramalarında
  (örn. `nmap`), tek bir kaynak kısa sürede aynı hedefte birçok **farklı**
  porta bağlantı denemesi yapar.
* **Kural:** Aynı kaynak IP'den, `port_scan_window_seconds` (varsayılan 5 sn)
  içinde `port_scan_threshold` (varsayılan 15) adetten fazla **benzersiz**
  hedef porta erişim denemesi olursa alarm üretilir. TCP ve UDP trafiği
  birlikte değerlendirilir.
* **Neden "benzersiz" port sayılır:** Aynı porta tekrar tekrar bağlanmak
  (örn. normal bir istemcinin retry mekanizması) tarama değildir; tarama
  davranışının ayırt edici özelliği port **çeşitliliğidir**.

### 3.3 Eşik Değerlerinin Ayarlanabilirliği

Gerçek ağlarda "normal" trafik hacmi ortama göre değişir (bir sunucunun
saniyede aldığı meşru bağlantı sayısı, bir istemcininkinden çok farklıdır).
Bu yüzden eşikler sabit kodlanmamış, CLI üzerinden parametrelendirilmiştir
(bkz. [§6](#6-cli-parametreleri)). Düşük eşik → daha hassas ama daha fazla
yanlış pozitif; yüksek eşik → daha az yanlış pozitif ama saldırıyı geç (veya
hiç) yakalamama riski. Bu ödünleşim (trade-off), IDS/IPS sistemlerinin
temel tasarım problemlerinden biridir.

---

## 4. Kurulum

### 4.1 Python Bağımlılıkları

```bash
pip install -r requirements.txt
```

### 4.2 Paket Yakalama Sürücüsü (İşletim Sistemine Özel)

Scapy, ham paket yakalamak için işletim sisteminin sunduğu düşük seviyeli
bir yakalama kütüphanesine ihtiyaç duyar:

| İşletim Sistemi | Gereken Bileşen | Not |
|---|---|---|
| **Windows** | [Npcap](https://npcap.com/#download) | "Install Npcap in WinPcap API-compatible Mode" seçeneğiyle kurulmalı |
| **Linux** | `libpcap` (genelde ön yüklü) | `sudo apt install libpcap-dev` (gerekirse) |
| **macOS** | `libpcap` (ön yüklü) | Ek kurulum genelde gerekmez |

> Npcap kurulu değilse Scapy `WARNING: No libpcap provider available!`
> uyarısı verir ve canlı yakalama çalışmaz.

### 4.3 Yetki Gereksinimi

Ham soket erişimi işletim sistemi tarafından ayrıcalıklı bir işlemdir:

* **Windows:** Terminali *"Yönetici olarak çalıştır"* ile açmak gerekir.
* **Linux/macOS:** `sudo python main.py ...` ile çalıştırılmalıdır.

Yetki yoksa program, ham `Traceback` yerine anlaşılır bir hata mesajı
basıp temiz şekilde sonlanır (bkz. `main.py` içindeki `PermissionError`
yakalama bloğu).

---

## 5. Kullanım

```bash
# Belirli arayüzde, sadece TCP trafiğini, IDS analiziyle birlikte izle
python main.py --interface "Wi-Fi" --filter "tcp" --ids

# 100 paket yakala ve dur (IDS kapalı, sadece izleme)
python main.py -i eth0 -c 100

# Sınırsız dinle, sadece ICMP (ping) trafiğine bak
python main.py -i eth0 -f "icmp"

# Eşikleri özelleştirerek daha hassas SYN flood tespiti yap
python main.py -i eth0 --ids --syn-threshold 10 --port-scan-threshold 8
```

---

## 6. CLI Parametreleri

| Parametre | Kısa | Varsayılan | Açıklama |
|---|---|---|---|
| `--interface` | `-i` | Sistem varsayılanı | Dinlenecek ağ arayüzü (örn. `eth0`, `Wi-Fi`) |
| `--count` | `-c` | `0` (sınırsız) | Yakalanacak paket sayısı |
| `--filter` | `-f` | Yok | BPF filtre ifadesi (örn. `"tcp"`, `"icmp"`, `"udp port 53"`) |
| `--ids` | — | Kapalı | Kural tabanlı IDS analizini aktif eder |
| `--syn-threshold` | — | `20` | SYN flood eşiği (pencere içi SYN sayısı) |
| `--port-scan-threshold` | — | `15` | Port tarama eşiği (pencere içi benzersiz port sayısı) |

Tüm parametrelerin güncel listesi için:

```bash
python main.py --help
```

---

## 7. Örnek Çıktı

```
12:04:01 [INFO] main: IDS modu aktif: SYN flood ve port tarama tespiti calisiyor.
12:04:01 [INFO] main: Dinleme basliyor -> arayuz=Wi-Fi, filtre=tcp, paket_sayisi=(sinirsiz)
TCP   192.168.1.34:51322 -> 93.184.216.34:443 | flags=S | payload=0B | len=60B
TCP   93.184.216.34:443 -> 192.168.1.34:51322 | flags=SA | payload=0B | len=60B
TCP   192.168.1.34:51322 -> 93.184.216.34:443 | flags=A | payload=0B | len=54B
TCP   10.0.0.15:44231 -> 192.168.1.34:22 | flags=S | payload=0B | len=60B
TCP   10.0.0.15:44231 -> 192.168.1.34:23 | flags=S | payload=0B | len=60B
TCP   10.0.0.15:44231 -> 192.168.1.34:80 | flags=S | payload=0B | len=60B
...
12:04:03 [WARNING] ids_engine: [PORT SCAN] Kaynak IP=10.0.0.15, son 5.0 saniyede 15 farkli porta erisim denemesi (esik=15) -> Olasi port tarama saldirisi.
...
12:04:07 [WARNING] ids_engine: [SYN FLOOD] Kaynak IP=203.0.113.9, son 5.0 saniyede 20 SYN paketi (esik=20) -> Olasi DoS saldirisi.
^C
12:04:12 [INFO] main: Kullanici tarafindan durduruldu (Ctrl+C).
12:04:12 [INFO] main: Dinleme tamamlandi. Toplam yakalanan paket: 187
```

---

## 8. Test Senaryoları

Gerçek saldırı trafiği üretmeden mantığı doğrulamak için **kendi
makinenize / laboratuvar ortamınıza karşı**, izniniz dahilinde:

```bash
# Port tarama simülasyonu (nmap kuruluysa)
nmap -sS -p 1-50 127.0.0.1

# SYN flood benzeri trafik (yalnızca kendi test ortamınızda, hping3 ile)
sudo hping3 -S -p 80 --flood 127.0.0.1
```

> Bu komutlar yalnızca **kendi cihazınızda veya yazılı izniniz olan bir
> laboratuvar ortamında** çalıştırılmalıdır (bkz. [§11](#11-yasal-uyarı)).

Ayrıca `ids_engine.IDSEngine` sınıfı Scapy'den bağımsız olduğundan, birim
testlerinde gerçek ağ trafiği yerine elle oluşturulmuş `PacketInfo`
nesneleri beslenerek (mock) SYN flood / port scan kuralları izole şekilde
test edilebilir.

---

## 9. Bilinen Sınırlamalar ve Geliştirme Fikirleri

* **Durum bilgisi kalıcı değil:** Sayaçlar yalnızca bellekte tutulur;
  program yeniden başlatıldığında sıfırlanır.
* **IP sahteciliği (spoofing) ayrımı yok:** Kaynak IP'nin gerçek olup
  olmadığı doğrulanmaz; bu, ham IP tabanlı tespitin doğal bir sınırıdır.
  Gerçek IDS/IPS ürünleri bunu TTL analizi, oran sınırlama (rate limiting)
  ve ek sezgisel yöntemlerle güçlendirir.
* **Genişleme fikirleri:**
  - Alarmları JSON/CSV olarak dosyaya veya bir SIEM'e (örn. Elastic) yazma.
  - IP başına dinamik whitelist/blacklist mekanizması.
  - UDP flood ve ICMP flood için ayrı kurallar.
  - Basit bir istatistik/özet raporu (`--summary`) üretme.


---

## 11. Yasal Uyarı

Bu araç yalnızca **eğitim amaçlıdır** ve **kendi sahip olduğunuz veya
üzerinde açık, yazılı izniniz bulunan ağlarda/sistemlerde** kullanılmak
üzere tasarlanmıştır. İzinsiz ağ dinleme (sniffing) ve saldırı simülasyonu
birçok ülkede yasa dışıdır ve ciddi hukuki sonuçlar doğurabilir. Bu proje
ile yapılan tüm testlerin sorumluluğu tamamen kullanıcıya aittir.
