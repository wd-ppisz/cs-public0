# Changelog

## Unreleased

- Limity ruchu na atakowany adres (ADR-054), domyślnie wyłączone: własna tabela
  `bridge cs_public0_guard` (priorytet −242) liczy ruch przychodzący na każdy chroniony adres
  i ogranicza nowe połączenia TCP, UDP, ICMP i fragmenty. Tryb `observe` tylko liczy, `enforce`
  odrzuca wyłącznie nadwyżkę. Metryki, zdarzenia, instalator z odbiorem i wycofaniem.
  [Opis](docs/traffic-guard.md).
- Limity ruchu, wersja 2: `tcp_limit_exempt` wyłącza wskazane pary adres i port z obu limitów
  nowych połączeń TCP. Ruch jest nadal mierzony, pozostałe limity bez zmian.
- Detektor skanów przychodzących (ADR-067), wersja 2: liczy różne nieudane pary (cel, port)
  od źródła w oknie czasu z EVE `flow` i rodzaje technik z EVE `alert`. Prosty, pierwszy skan
  jest tylko zapisywany; blokadę powoduje lista IOC, powtórka, duża liczba par albo kilka
  technik naraz. W trybie `enforce` własna tabela `bridge cs_public0_scan` (priorytet −245)
  odrzuca początkowe SYN zablokowanego źródła, z TTL. Progi są parametrami konfiguracji.
  Whitelista z datą ważności, limit decyzji, ograniczony stan, polecenia `verify` i `unblock`.
  [Opis](docs/scan-detector.md).
- Kandydat sondy flow (etap E0, nieaktywny domyślnie): obiekt eBPF TCX tylko do
  odczytu na tapach gości i uplinku, rekordy SYN z ISN do korelacji SNAT,
  detektory zachowania w trybie observe. [Opis](docs/flow-probe.md).
- Sonda flow: stan okna detektorów D1–D3 ograniczony niezależnie od tempa
  rekordów (zalew SYN nie zwiększa pamięci ani czasu oceny).
- Sonda flow, D5: cały skonfigurowany zakres odstępów jest wykrywalny. Historia par
  wynika z progów zamiast stałej godziny, w której połączenia rzadsze niż co ok. 327 s
  nigdy nie osiągały wymaganej liczby. Jednorazowe cele są szybko zapominane, a przy
  pełnym limicie parę traci VM, która ma ich najwięcej: skan nie wypiera par spokojnych
  sąsiadów i ma stały koszt.
- Sonda flow, D6: licznik obejmuje każdą ramkę VM, w tym IPv6 i dalsze fragmenty IP
  (zmiana obiektu eBPF, ABI map bez zmian), a cofnięcie zegara hosta nie zawyża wyniku.
- Sonda flow: progi są sprawdzane przy `load` i w playbooku przed zmianą hosta. Nieznane
  klucze i wartości, z którymi detektor by nie działał, są odrzucane. `unload` czyta
  z konfiguracji tylko `pin_dir`.
- Sonda flow: cofnięcie zegara hosta nie wstrzymuje oceny D5, odświeżania mapy tap → VM
  ani ponownych zgłoszeń po okresie wyciszenia (poza dobowym wyciszeniem pary D5, które
  liczy czas rekordów i wydłuża się o wielkość cofnięcia).
- `flow_ship.py`: wysyłka spoolu sondy do ClickHouse po HTTPS z weryfikacją
  certyfikatu i deterministycznym tokenem deduplikacji partii.
- Updater IP v6: dopuszczalny wiek publikacji 96 h dla Spamhaus, IPsum i FireHOL
  oraz 72 h dla IPInsights, Feodo i OTX. Lista, której dostawca nie wydał przez
  ponad dwa dni, nadal blokuje. ThreatFox zostaje przy 24 h, granicy katalogu
  pasywnego DNS. Ważność zachowanych list wynika z zainstalowanej polityki.
  Playbook instaluje zgodnego następcę obok poprzednika bez przerwy w DROP.
- Updater IP v7: odpowiedź API ThreatFox ma własny limit 64 MiB zamiast 16 MiB.
  Siedmiodniowa odpowiedź `get_iocs` urosła do 16,1 MiB (27.11.2026) i była
  odrzucana na wszystkich sensorach. Pozostałe źródła zachowują limit 16 MiB.
- Updater IP v8: usunięte źródło Feodo Tracker. Lista od 4.03.2026 nie była
  aktualizowana (jeden adres), więc nigdy nie przeszła granicy wieku. Wykrywanie
  C2 botnetów zapewniają wskaźniki `botnet_cc` z ThreatFox. Zainstalowana
  konfiguracja może nadal wymieniać `feodo`: updater akceptuje tę nazwę, nie
  pobiera źródła, nie publikuje jego metryk i usuwa jego stan. Zgodny następca
  v7 bez zmiany konfiguracji i bez przerwy w DROP.
- Czytnik pasywnego DNS v3: przy rotacji `eve.json` najpierw dokańcza
  zarchiwizowaną generację (`eve.json.1`), dopiero potem czyta nowy inode —
  wspólny `source_stream` z kolektorem egress. Wcześniej rekordy dopisane do
  starego pliku między ostatnim odczytem a rotacją ginęły. Licznik
  `cs_public0_dns_collection_gaps_total{reason="inode_change"}` nadal rośnie
  o jeden na rotację. Migracja z v2: `tools/dns_reader_upgrade.py` (bez restartu
  producenta i bez utraty historii). Bundle v3 zawiera bieżący
  `egress_collector.py`, więc limity cyklu czytnika DNS to 50000 rekordów
  i 32 MiB (v2 miał 1000 i 2 MiB).
- Updater IP v9: dopuszczalny wiek publikacji Spamhaus DROP 168 h zamiast 96 h.
  Dostawca często nie wydaje listy od czwartku do poniedziałku (95 h i 87 h
  w grudniu 2026), a w święta 2026 przerwa przekroczyła 96 h i ok. 1060 zakresów
  wypadło z DROP. IPsum i FireHOL zostają przy 96 h, pozostałe źródła bez zmian.
  Zgodny następca v8 bez zmiany konfiguracji i bez przerwy w DROP.

## 1.1.0 — 2026-11-11

- Automatyczna kwalifikacja wybranych reguł ALERT → DROP: CISA KEV, FIRST EPSS,
  przypięty silnik i reguły, replay dodatni/legalny/egress oraz kontrolowany canary.
- Profil technologiczny ogranicza nowe promocje do jawnego stosu i widocznych
  protokołów; ogólny korpus testowy zachowuje przykłady innych technologii.
- Kolektor egress z trwałym kursorem, dowodami EVE i klasyfikacją rewizji 2.
  IPInsights jest wyłącznie kontekstem reputacji ingress, bez blokowania.
- Niezależne feedy IP/IOC i inwentarz SID/rev/CVE. IPsum3 oraz Spamhaus mogą
  blokować tylko początkowy TCP SYN ingress do chronionej sieci; egress pozostaje
  bez blokad reputacyjnych. Daty pobrania, ważność i rzeczywisty apply są rozdzielone.
- Pasywny DNS EVE v3 i dokładne dopasowanie domen ThreatFox, bez DNS RPZ.
- Poprawki wzrostu feedów, odnowienia TTL i zachowania cache, kursora oraz historii
  podczas migracji; niezmienione cykle nie udają nowego wdrożenia.
- Playbooki, metryki i dokumentacja integracji z centralnym monitoringiem.
- Ograniczenie NFQUEUE/fail-open pozostaje znane. G6 i kwalifikacja konkretnej
  instalacji nie wynikają z numeru wydania. [Szczegóły](docs/releases/v1.1.0.md).

## 1.0.0 — 2026-10-30

- Parameterized IPv4 bridge/NFQUEUE controller with scoped table ownership.
- Explicit Ansible activation and systemd lifecycle.
- Alert-only configuration, local telemetry, alerts and dashboard.
- Offline regression tests and disposable namespace dataplane smoke.
- Installation, rollback, compatibility and security documentation.
