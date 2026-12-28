# Detektor skanów przychodzących (ADR-067)

Stan: **wersja 2**. Nieaktywny domyślnie. Tryb wybiera konfiguracja:

- `observe` zapisuje decyzje i liczy pakiety, tabela nft nie ma żadnego werdyktu;
- `enforce` dodatkowo odrzuca początkowe SYN zablokowanego źródła do sieci chronionych;
- `off` usuwa własną tabelę.

## Co robi

Skan portów z jednego adresu trafia w wiele celów i portów, a prawie żadne połączenie
się nie udaje. Legalny klient o dużym tempie łączy się wiele razy z jedną usługą
i kończy handshake. Detektor rozróżnia je po **liczbie różnych nieudanych par
(cel, port)** od jednego źródła w oknie czasu, nie po tempie.

| Element | Znaczenie |
|---|---|
| Wejście | EVE `flow` (TCP do sieci `protected`, źródło spoza własnych sieci i zakresów specjalnych) oraz EVE `alert` (rodzaje technik) |
| Nieudany przepływ | klient wysłał SYN, a handshake się nie zakończył (brak odpowiedzi, RST albo SYN-ACK zakończony RST skanera). Przepływ z luką w strumieniu, nieznanymi flagami serwera albo widziany od środka nie jest dowodem |
| Próg skanu | w oknie `window_seconds` co najmniej `min_pairs` różnych nieudanych par i `min_ports` różnych portów |
| Czas dowodu | `flow.start` z EVE; przepływ starszy niż okno (z zapasem 120 s na opóźnienie EVE) jest pomijany (`late`) |

Suricata musi zapisywać do EVE typy `flow` i `alert`. Bez `flow` detektor niczego nie wykryje.

## Decyzje

Reakcja zależy od intensywności skanu:

| Powód (`reasons`) | Warunek | Reakcja |
|---|---|---|
| `reputation` | próg skanu i adres na liście IOC updatera IP | blokada |
| `repeat` | próg skanu ponownie w ciągu `repeat_window_seconds` | blokada |
| `volume` | co najmniej `block_pairs` różnych nieudanych par w oknie | blokada |
| `techniques` | próg skanu i co najmniej `block_techniques` rodzajów technik w oknie | blokada |
| brak | próg skanu po raz pierwszy, żaden z powyższych warunków | tylko zapis |

- Reputacja nigdy nie wystarcza sama: bez progu skanu nie ma decyzji, także dla IPInsights.
- Zapis nie kończy obserwacji. Ten sam skan może po chwili przekroczyć `volume` albo
  `techniques` i wtedy jest blokowany z pierwszym TTL.
- `repeat` jest możliwy najwcześniej pełne okno po ostatnim wystąpieniu i liczy tylko
  dowody nowsze od niego. Skan, który trwa dalej po upływie okna, jest więc powtórką, a sam
  ogon zapisanego skanu nie.
- TTL blokady to kolejne wartości `ttl_seconds` dla kolejnych wystąpień w ciągu
  `repeat_window_seconds`.
- Progi są parametrami wdrożenia. Repozytorium nie zawiera wartości zmierzonych na
  czyimkolwiek ruchu; przed `enforce` sprawdź je poleceniem `replay` na własnym EVE.

Rodzaje technik są liczone, nie sygnatury:

| Rodzaj | Przykłady alertów |
|---|---|
| `port_probe` | `ET SCAN Suspicious inbound to …`, `Potential SSH/VNC Scan`, `Rapid …`, `Behavioral …` |
| `packet_anomaly` | zdarzenia dekodera i strumienia Suricaty (`SURICATA ICMPv4 …`, `TCP option …`, `STREAM …`) |
| `protocol_probe` | pozostałe zdarzenia protokołów (`SURICATA TLS …`, `SURICATA HTTP …`) |
| `application_probe` | każda inna sygnatura (sondy konkretnych aplikacji, próby exploitów) |

Sygnatury reputacyjne (`ET CINS`, `ET DROP`, `ET TOR`, `ET COMPROMISED` i podobne) nie są
techniką. Alert liczy się tylko dla strony, która otworzyła przepływ, i tylko gdy cel
jest chroniony.

## Tabela nft

Własna tabela `bridge cs_public0_scan` (właściciel w komentarzu `cs-public0-scan-v2`),
łańcuch na haku `forward` z priorytetem **−245**: po DROP IP intelligence (−250), przed
NFQUEUE (−240).

```
set protected    { type ipv4_addr; flags interval; }
set scan_block   { type ipv4_addr; flags timeout; size 4096; }
set scan_record  { type ipv4_addr; flags timeout; size 4096; }
meta ibrname "public0" meta obrname "public0" ip daddr @protected ip saddr @scan_block
    tcp flags & (fin | syn | rst | ack) == syn counter name block_syn drop     # drop tylko w enforce
meta ibrname "public0" meta obrname "public0" ip daddr @protected ip saddr @scan_record
    tcp flags & (fin | syn | rst | ack) == syn counter name record_syn
```

- Odrzucany jest wyłącznie początkowy SYN. Nawiązane połączenia, odpowiedzi na połączenia
  wychodzące gościa, UDP, ICMP i cele niechronione przechodzą bez zmian.
- Adres jest najwyżej w jednym zestawie. Zmiana zestawu i odnowienie czasu to jedna
  transakcja nft (`destroy element` + `add element`), więc wymagane jest jądro i nft
  z obsługą `destroy`; instalacja sprawdza to przy tworzeniu tabeli.
- Elementy wygasają w jądrze. Zatrzymany detektor nie zostawia blokady dłuższej niż TTL.
- Wymiana tabeli (rozmiar, sieci) przenosi trwające blokady. Zmiana trybu i przejście
  z wersji 1 zaczynają od pustych zestawów.

## Ograniczenia

- EVE zapisuje nieudany przepływ dopiero po jego zamknięciu, więc decyzja zapada po
  kilkudziesięciu sekundach. Krótki, jednorazowy zryw kończy się przed blokadą.
- Decyzja jest lokalna: każdy sensor widzi tylko ruch do własnych gości. Skan rozłożony na
  wiele hostów albo wiele adresów źródłowych może nie przekroczyć progu na żadnym z nich.
- Adres źródłowy SYN można podrobić. Nieudane pary nie dowodzą, że ruch wysłał właściciel
  adresu. Skutek ogranicza krótki TTL, zakres reguły (nowe połączenia do sieci chronionych),
  limit decyzji i whitelista. Własne sondy i ważnych partnerów wpisz na whitelistę.
- Klient, który sam wywołuje wiele nieudanych połączeń na różne porty (na przykład zepsuty
  FTP w trybie pasywnym), wygląda jak skaner. Metryka
  `blocks_with_handshakes_total{reputation="none"}` wskazuje działające blokady spoza list,
  które miały też udane połączenia.

## Bezpieczniki

- Whitelista w konfiguracji (IaC). Wpis to adres albo prefiks nie szerszy niż /24
  z polami `kind` (`reported` albo `own_probe`), `reporter`, `reason`, `added`
  i `expires`. Wpis `reported` musi mieć datę ważności. Trafienie jest liczone, decyzji nie
  ma. Nowy wpis zwalnia trwającą blokadę przy starcie detektora.
- Limit decyzji na minutę. Po przekroczeniu nie ma nowych decyzji, rośnie `rate_limited`,
  a zebrane dowody zostają. Same zapisy mogą zużyć najwyżej połowę limitu, więc zalew
  z podrobionych adresów, które tylko się zapisują, nie odbiera miejsca blokadom.
- Pełny zestaw: brak nowych elementów (fail-open), decyzja jest zgłaszana ze statusem
  `set_full`. Po nim i po błędzie jądra to samo źródło jest oceniane ponownie po minucie,
  z zachowanymi dowodami.
- Ograniczony stan: maksymalnie 20 000 śledzonych źródeł i 400 000 par łącznie. Najdawniej
  aktualizowane źródła są usuwane jako pierwsze.
- Rekord z czasem z przyszłości nie przesuwa okna innych źródeł. Cofnięcie zegara hosta
  kasuje zebrane dowody, a trwające blokady i historia zachowują swój pozostały czas i wiek.
- EVE jest czytane od końca pliku, bez odtwarzania historii. Obsłużone są obie rotacje:
  zmiana nazwy i copytruncate. Luki są liczone, nigdy zgadywane.
- Zaległość w odczycie EVE powyżej 64 MiB jest pomijana i liczona (`backlog`): blokada na
  dowodach sprzed wielu minut byłaby spóźniona i mogłaby trafić w kogoś, kto już nie skanuje.
- Pełny dysk albo uszkodzony plik reputacji nie zatrzymuje detektora. Brak świeżych metryk
  i nieświeża reputacja mają własne alerty.

## Zdarzenia i metryki

Jedna linia JSON na decyzję w `/var/lib/cs-public0-scan/events.jsonl` (schemat
`cs-public0-scan-decision-v2`), nigdy jedna na przepływ. Najważniejsze pola: `action`
(`record` albo `block`), `reasons`, `techniques`, `enforcement` (`drop_syn` tylko wtedy, gdy
jądro przyjęło blokadę w trybie `enforce`, inaczej `none`) i `kernel`. Pola wspólne
(`observed_unix`, `remote_ip`, `direction`, `category`, `evidence_kind=scan_decision`,
`ioc.matched_sources`) mają kształt adaptera Wazuh sensora. Plik rotuje się sam przy 8 MiB.

Metryki `cs_public0_scan_*` w pliku textfile node_exportera nie mają etykiet z adresami IP.
Najważniejsze: `enforcing`, `kernel_table_conforms` (dokładne reguły bieżącego trybu),
`decisions_total{action,reputation}`, `block_reasons_total{reason}`,
`syn_packets_total{set}` (dla `scan_block` w `enforce` to pakiety odrzucone),
`active_sources{set}`, luki EVE, bezpieczniki i świeżość reputacji.

## Instalacja i obsługa

`ansible/scan.yml` (jeden jawny host, przypięte SHA-256 `scan_detector.py`
i `egress_model.py`). Konfiguracja jest najpierw sprawdzana zainstalowanym kodem, dopiero
potem zastępuje bieżącą. Odbiór wymaga świeżych metryk wybranego trybu, nowych rekordów EVE
`flow`, procesu uruchomionego po ostatniej zmianie plików i niezależnego odczytu tabeli
(`verify`). Nieudany odbiór zatrzymuje i wyłącza jednostkę oraz usuwa jej tabelę (fail-open).
Host bez ruchu klientów nie ma przepływów TCP, najwyżej rozgłoszenia i pakiety protokołów routingu.
Przechodzi odbiór po 75 s tylko wtedy, gdy detektor czyta plik EVE, a według rekordów `stats` Suricaty
od ostatniego sprzed tego okna przybywa mniej niż 5 pakietów na sekundę i licznik się nie cofa.
Rekord `flow` TCP w tym oknie, którego detektor nie policzył, oznacza nieudany odbiór. Bez restartu Suricaty i bez zmian w tabelach innych właścicieli.

- Zwolnienie adresu od razu: `scan_detector.py unblock --config … --address …`. Działa do
  końca pierwotnego TTL; trwały wyjątek należy do whitelisty.
- Wycofanie: `cs_public0_scan_enable=false` zatrzymuje jednostkę i usuwa własną tabelę razem
  z blokadami i plik metryk. Niczego nie instaluje i nie wymaga plików wydania. Wersja 1
  odmawia pracy z tabelą wersji 2, więc przed powrotem do niej najpierw wykonaj wycofanie.

## Weryfikacja

- `tests/test_scan_detector.py`: kontrakt konfiguracji, klasyfikacja EVE i technik, progi,
  powtórki, whitelista, bezpieczniki, TTL, kontrakt nft, rotacje EVE i przebieg usługi
  z atrapą nft.
- `tests/integration/scan.py` (root, pusty netns): prawdziwa tabela na mostku `public0`
  i surowe ramki. Sprawdza `observe` i `enforce`, przepuszczanie pakietów nawiązanych
  połączeń, odnowienie i wygaśnięcie blokady, limit zestawu, wymianę tabeli, przejście
  z wersji 1, współistnienie z IP intelligence, restart usługi, `verify`, `unblock`
  i odmowę obcej tabeli. Na sensorze:
  `systemd-run --wait --pipe --property=PrivateNetwork=yes python3 -B tests/integration/scan.py`.
- `scan_detector.py replay --config … --ioc … --eve <pliki>` odtwarza decyzje na zachowanym
  EVE (także `.gz`) bez jądra i bez zapisu zdarzeń.
