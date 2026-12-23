# Sonda flow: obserwacja pierwszych pakietów na tapach gości i uplinku

Stan: **kandydat (etap E0)**, nieaktywny domyślnie i niebędący częścią wydania 1.1.
Instalacja na hoście nie jest odbiorem; wymaga osobnych bramek LAB.

## Cel i granica

Sonda zbiera metadane pierwszych pakietów połączeń w dwóch miejscach:

| Program | Dołączenie | Co widzi |
|---|---|---|
| `flow_guest_out` | TCX ingress na tapie gościa (np. `vnetN`) | ruch wychodzący z VM, **przed** routerem i SNAT |
| `flow_guest_in` | TCX egress na tapie gościa | odpowiedzi do VM (SYN-ACK, RST) — liczniki nieudanych prób |
| `flow_uplink` | TCX egress na uplinku mostu (np. VLAN publiczny) | ten sam ruch **po** SNAT |

Rekord (IPv4 TCP SYN bez ACK) zawiera czas, interfejs, adresy, porty, numer
sekwencyjny (ISN), TTL i IP ID. SNAT w netfilterze nie zmienia ISN, więc
złączenie `(adres docelowy, port docelowy, ISN)` po obu stronach przypisuje
publiczny `IP:port` do konkretnego tapu — bez zgadywania i bez zmian w routerze
CloudStack. Korelacja i magazyn są poza tym komponentem.

Sonda **niczego nie blokuje**: każdy program zwraca `TCX_NEXT` (kontynuacja
łańcucha innych właścicieli), nie przekierowuje i nie modyfikuje pakietów.
Pełny kolejka rekordów oznacza zgubiony rekord (licznik), nigdy opóźnienie pakietu.

## Dlaczego TCX, a nie `clsact`

Limity pasma libvirt (np. oferty CloudStack) instalują na tapach qdisc
`htb` i `ingress`; `clsact` i `ingress` się wykluczają. TCX (jądro ≥ 6.6)
działa niezależnie od qdisców. Dołączenia są wykonywane `BPF_PROG_ATTACH`
bez linku, więc przetrwają restart demona; odpięcie wskazuje konkretny program
sondy i nie rusza cudzych programów TCX. Gdy interfejs znika, jądro usuwa
dołączenie samo.

## Komponenty

- `bpf/flow_probe.c` — obiekt eBPF (licencja `GPL-2.0-only OR BSD-2-Clause`),
  budowany w CI (`clang -target bpf`); hosty nie potrzebują kompilatora.
- `runtime/flow_probe.py` — demon w samej bibliotece standardowej Pythona:
  `load` (`bpftool prog loadall` + przypięcie w `/sys/fs/bpf/...`), `run`,
  `once`, `unload`. Mapy czyta wywołaniami `bpf(2)` przez `ctypes`.
- Mapowanie tap → VM z `/run/libvirt/qemu/*.xml` (UUID domeny, nazwa, MAC);
  systemowe VM CloudStack (`r-`, `s-`, `v-`) są pomijane.
- Wyjście: `records-*.jsonl` (spool z rotacją godzinową i limitem plików),
  `events.jsonl` (detektory w trybie observe), metryki textfile
  `cs_public0_flow_*` — **bez adresów IP i identyfikatorów VM w etykietach**.

## Detektory (observe, progi do kalibracji)

| ID | Sygnał | Źródło |
|---|---|---|
| D1 | tempo nowych połączeń TCP z VM | rekordy w oknie 60 s |
| D2 | liczba różnych adresów docelowych | rekordy w oknie 60 s |
| D3 | fan-out na porty usług (22, 23, 25, 445, 3389, 5900) | rekordy w oknie 60 s |
| D4 | odsetek własnych prób TCP VM bez SYN-ACK | liczniki jądra per tap (`syn_out` — SYN bez ACK wysłany przez VM, `synack_in`/`rst_in` — odpowiedzi do VM), przyrost na cykl w oknie 60 s; zdarzenie, gdy co najmniej `D4_min_syn` SYN i odsetek bez SYN-ACK ≥ `D4_failed_conn_ratio` (domyślnie 300 i 0,9). Połączenia przychodzące się nie liczą (ich SYN-ACK wychodzi z VM); zmiana VM na tym samym ifindex albo cofnięcie licznika ustawia nową bazę |
| D5 | beaconing — regularne połączenia VM do tego samego publicznego celu | rekordy SYN per (VM, cel, port); retransmisje (ten sam ISN) to jedno połączenie. Zdarzenie `D5_beaconing` (z `dst_ip`, `dst_port`, `interval_s`, `connections`), gdy co najmniej `D5_min_conn` połączeń, średni odstęp w [`D5_min_interval_s`, `D5_max_interval_s`] i współczynnik zmienności odstępów ≤ `D5_beacon_cv` (domyślnie 12, 10–600 s, 0,1). Para, która ma tyle połączeń w ostatniej godzinie, jest oceniana na tej godzinie, rzadsza na całej historii. Długość historii wynika z progów: `D5_min_conn` × `D5_max_interval_s` + 120 s, co najmniej 1 h (domyślnie 7320 s), więc cały podany zakres odstępów jest wykrywalny; połączenia według harmonogramu co 10 minut dają zdarzenie po ok. 2 h. Granica dotyczy średniej: pętla z pauzą 600 s ma odstęp o czas jednego obiegu dłuższy i mieści się w zakresie dopiero przy wyższym `D5_max_interval_s`. Progi wymagające ponad 24 h historii są odrzucane przy starcie. Pole `window_s` mówi, z jakiego okresu pochodzi ocena. Para jest raportowana najwyżej raz na dobę, dopóki sonda ją pamięta (restart albo wypadnięcie z limitu pozwala zgłosić ją wcześniej). Adresy prywatne, CGNAT, loopback i link-local są pomijane zawsze, `D5_exclude_nets` pozwala dodać własne pule operatora. Para, która ma mniej niż `D5_min_conn` połączeń i milczy dłużej, niż dopuszcza próg zmienności (`D5_max_interval_s` × (1 + `D5_beacon_cv` × 8), domyślnie 1080 s), jest zapominana, bo seria z taką przerwą i tak nie zostałaby zgłoszona. Śledzonych jest najwyżej 16 384 par na hoście; przy pełnym limicie wypada najdawniej widziana para VM, która ma ich najwięcej, więc skan nie wypiera par spokojnych sąsiadów. Ocena co 60 s. Legalne odpytywanie (monitoring, synchronizacja poczty, API) też jest regularne: zdarzenie to sygnał do przeglądu, nie werdykt |
| D6 | wolumen wychodzący VM | te same liczniki jądra per tap (`packets_out`, `bytes_out` — wszystkie ramki wysłane przez VM: IPv4 z każdym fragmentem, IPv6 i pozostałe, także do adresów prywatnych; ramka GSO/TSO przekazana przez gościa w całości liczy się jako jeden pakiet), średnia z 60 s liczona zegarem monotonicznym, więc korekta czasu hosta jej nie zmienia; zdarzenie `D6_out_volume`, gdy ≥ `D6_out_bps` bit/s albo ≥ `D6_out_pps` pakietów/s (domyślnie 2 Gbit/s i 100 tys.; punkt startu do kalibracji). Pole `measure` mówi, który próg przekroczono; `out_bps`/`out_pps` niosą oba pomiary. Utrata ciągłości (jak w D4) skraca okno, więc może tylko zaniżyć wynik. Stosunek wyjście/wejście (ADR-066) jeszcze nie jest liczony: jądro nie zlicza bajtów przychodzących do VM |
| D7 | DNS IOC per VM | pytania DNS gościa (UDP 53, pierwsze 128 B) porównane z kwalifikowanym katalogiem ThreatFox modułu DNS IOC (`dns_catalog_file`, ta sama klasa `DomainCatalog`); zapisywane wyłącznie trafienia, pozostałe nazwy odrzucane w pamięci; katalog nieaktualny = D7 wstrzymany (`dns_catalog_fresh=0`) |

Progi domyślne są wyłącznie punktem startu; zdarzenie nie jest werdyktem.
Klucz `thresholds` w konfiguracji hosta zastępuje cały słownik domyślny, a brak progu
detektora wyłącza ten detektor. Zmieniając jeden próg (albo dodając `D5_exclude_nets`),
podaj komplet pozostałych. Wartość `null` przy progu D1, D4, D5 (`D5_beacon_cv`) i D6 wyłącza
go tak samo jak brak klucza. Progi, z którymi detektor by nie działał, zatrzymują `load`
i `run` z opisem błędu: nieznany klucz, zły typ, wartość niedodatnia (zero dopuszczają
`D4_min_syn` i `D5_min_interval_s`), `D4_failed_conn_ratio` powyżej 1, `D3_service_fanout`
bez `service_ports`, wpis `D5_exclude_nets` inny niż sieć IPv4 w notacji CIDR. Playbook
`ansible/flow.yml` robi tę samą kontrolę, zanim zmieni cokolwiek na hoście. `unload` czyta
z konfiguracji tylko `pin_dir`, więc zła wartość albo nieznany klucz w innym miejscu nie
zostawia dołączonych programów; plik musi jednak pozostać poprawnym JSON-em.

## Zegar i korelacja

Demon odczytuje stan zegara jądra (`adjtimex`, tylko odczyt) i publikuje
`cs_public0_flow_clock_synced` oraz `cs_public0_flow_clock_maxerror_seconds`.
Brak synchronizacji albo błąd większy niż `clock_max_error_ms` zeruje
`continuity_known`. Funkcja `correlate()` jest referencją dla centralnego
korelatora: klucz `(dst_ip, dst_port, isn)` + TTL −1 + okno czasowe, wybór rekordu
najbliższego w czasie (retransmisje SYN mają ten sam ISN), estymacja stałego
rozjazdu zegarów jako mediany opóźnień i flaga niejednoznaczności.

## Wysyłka do ClickHouse (`flow_ship.py`)

Osobny proces (tylko biblioteka standardowa) czyta pliki `records-*.jsonl` od
zapisanego przesunięcia i wysyła pełne linie partiami (`INSERT ... FORMAT
JSONEachRow`) do tabel `syn_vnet` (strona gościa) i `syn_public0` (uplink)
przez HTTPS. Przesunięcie rośnie dopiero po potwierdzeniu wstawienia.

- **Deduplikacja:** każda partia ma deterministyczny `insert_deduplication_token`
  z (sensor, plik, zakres bajtów, tabela). Zakres jest zapisywany w stanie *przed*
  wysłaniem, więc po awarii ponawiany jest dokładnie ten sam zakres, a serwer
  odrzuca duplikat. Wymaga po stronie serwera: `non_replicated_deduplication_window`
  na tabelach (także docelowych widoków zmaterializowanych), `async_insert = 0`
  i `deduplicate_blocks_in_dependent_materialized_views = 1` dla konta piszącego.
- **TLS:** weryfikacja certyfikatu zawsze, także przy łączeniu po adresie IP
  (nazwa z `server_name` jako SNI); lista `endpoints` próbowana po kolei,
  odmowa uwierzytelnionego serwera (HTTP ≠ 200) nie jest ponawiana na innym węźle.
- **Konto:** tylko `INSERT` na tabelach wejściowych; hasło w pliku dostępnym
  wyłącznie dla roota (`password_file`).
- **Straty:** plik usunięty przez retencję sondy przed wysłaniem całości zwiększa
  `cs_public0_flow_ship_unshipped_files_total`; metryki `cs_public0_flow_ship_*`
  w osobnym pliku textfile.
- **Zdarzenia detektorów:** `events.jsonl` (D1–D7; tryb observe) trafia do
  tabeli `public0_events` z `source = 'flow'`, `category` = nazwa detektora, SID
  z kontraktu zdarzeń (D1–D7 = 100321–100327) i `vm_uuid` znanym sondzie z tapu
  (`attribution = 'vm'`, bez VM: `unresolved`). Zdarzenie D5 niesie też cel połączenia
  (`dst_ip`, `dst_port`). `event_id` to SHA-256 kanonicznej
  postaci zdarzenia, `record_sha256` — skrót dokładnej linii ze spoolu (referencja
  dowodu). Przesunięcie jest związane z i-węzłem pliku: po rotacji
  (`events.jsonl` → `events.jsonl.1`) najpierw wysyłana jest reszta starego pliku;
  utracona rotacja zwiększa ten sam licznik strat. Licznik wysłanych:
  `cs_public0_flow_ship_events_total`.

```sh
python3 runtime/flow_ship.py once --config /etc/cs-public0/flow-ship.json
```

## Instalacja na hoście (`ansible/flow.yml`)

Jeden jawny host (`-e target=<host>`), domyślnie wyłączone (`cs_public0_flow_enable`).
Playbook wymaga pinów SHA-256 dokładnie plików z `BUNDLE_FILES` (`flow_probe.py`,
`flow_ship.py`, `dns_ioc.py`, `egress_model.py`, `flow_probe.o`) i sprawdza je przed
kopiowaniem i po instalacji; odmawia przy jądrze < 6.6, braku `bpftool`, bpffs lub BTF,
nieistniejącym uplinku i obcych plikach w katalogu pakietu. Instaluje dwie usługi:

- `cs-public0-flow.service` — `load` przed startem, `run`, `unload` po zatrzymaniu
  (zatrzymanie zawsze odpina wszystkie własne programy); `python3 -I`, limity CPU/pamięci;
- `cs-public0-flow-ship.service` — wysyłka spoolu, `ProtectSystem=strict`, spool tylko do odczytu.

Odbiór w playbooku wymaga dowodu pozytywnego: obie usługi aktywne, `cs_public0_flow_attachments`
> 0 i `cs_public0_flow_attachments_missing` = 0. Obiekt eBPF z CI trzeba wcześniej załadować
na jądrze docelowym (weryfikatory różnych wersji jądra różnią się).

## Testy

```sh
python3 -m unittest tests.test_flow_probe -v
# root, obiekt z CI, bpftool; jednorazowy veth + namespace:
sudo FLOW_OBJECT=flow-out/flow_probe.o python3 -B tests/integration/flow.py
```

Smoke sprawdza dołączenie TCX, rekordy z poprawną krotką i ISN, liczniki RST,
liczniki wolumenu dla IPv6 i fragmentowanych datagramów,
idempotentną rekonsyliację, brak adresów w metrykach i odpięcie wyłącznie
własnych programów. Kod wyjścia 77 oznacza brak warunków wstępnych, nie zaliczenie.

## Ograniczenia

Rekordy i detektory D1–D5 obejmują IPv4 i TCP SYN, D7 zapytania DNS po IPv4; pozostały ruch, w tym IPv6, liczy tylko D6. Okna detektorów
są lokalne dla hosta (migracja VM zeruje okno; dla D4 zniknięcie tapu, przerwa > 30 s albo cofnięcie licznika usuwa okno VM zamiast oceniać je bez odpowiedzi). Przypisanie tap → VM jest odświeżane co 30 s: nowa VM, która w tym czasie dostanie nazwę `vnetN` po usuniętej, może zostać chwilowo przypisana do poprzedniej (dotyczy wszystkich detektorów i rekordów). Brak zdarzenia przy
`continuity_known=0` nie dowodzi braku nadużycia.
