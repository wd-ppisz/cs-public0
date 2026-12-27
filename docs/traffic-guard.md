# Limity ruchu na atakowany adres (ADR-054)

Osobna warstwa nftables, która liczy ruch przychodzący IPv4 na każdy chroniony adres
i ogranicza go, gdy przekroczy próg. Ma dwa cele:

- zalew jednego adresu nie zapełnia kolejki wspólnej inspekcji i nie odbiera jej pozostałym
  maszynom na hoście,
- operator widzi, który adres jest atakowany i jakim rodzajem ruchu.

Status: domyślnie wyłączona. Zaczynaj od `observe` i włącz `enforce` dopiero po kalibracji
progów na własnym ruchu.

## Czego nie robi

- Nie pomoże, gdy atak zapełni łącze. Taki ruch może zatrzymać tylko operator łącza.
- Przy zalewie z fałszywych adresów część nowych połączeń do atakowanego adresu też przepada.
- Nie rozpoznaje ataków na aplikację. Połączenia HTTP poniżej progu przechodzą.
- Nie banuje źródeł i nie ogranicza pakietów TCP trwających połączeń. Zalew pakietami ACK
  widać w liczniku `class="all"`, ale nie jest ograniczany.
- Nie obejmuje IPv6.

## Jak działa

Tabela `bridge cs_public0_guard` ma jeden łańcuch `forward` o priorytecie −242: po tabelach,
które odrzucają znane adresy (−250) i skany (−245), a przed kolejką Suricaty (−240). Dzięki
temu pakiety już odrzucone nie zużywają limitu atakowanego adresu.

| Limit | Liczone pakiety | Klucz |
|---|---|---|
| `tcp_source` | początkowe SYN | źródło + adres docelowy, sprawdzany jako pierwszy |
| `tcp_new` | początkowe SYN | adres docelowy |
| `udp`, `icmp` | niefragmentowane pakiety protokołu | adres docelowy |
| `fragment` | fragmenty IPv4 dowolnego protokołu | adres docelowy |

Do każdego klucza dochodzi port wyjściowy mostu. Ramkę do nieznanego adresu MAC most kopiuje na
wszystkie porty i każda kopia przechodzi przez łańcuch osobno. Dzięki temu kopia zużywa limit
tylko swojego portu, a metryki i zdarzenia podają przyrost z najbardziej obciążonego portu, czyli
liczbę pakietów, a nie kopii.

Każdy limit to kubełek żetonów w jądrze: `rate` na sekundę i zapas `burst`. Limit ustawiony
na `null` jest tylko mierzony. W `enforce` jądro odrzuca wyłącznie nadwyżkę, w `observe`
reguły są te same, ale nic nie odrzucają.

Usługa, która z natury przyjmuje dużo nowych połączeń z jednego źródła (np. magazyn S3), może
być wyłączona z obu limitów TCP przez `tcp_limit_exempt`. Wyjątek to para adres i port, więc
inne porty tego adresu dalej mają limity, a UDP, ICMP i fragmenty liczą się bez zmian.
Połączenia objęte wyjątkiem są nadal mierzone w `class="tcp_new"`, ale nie zużywają kubełków,
nie zajmują miejsca w zbiorze źródeł i nie są zgłaszane jako przekroczenie. Skutek uboczny:
zalew nowych połączeń na taki port nie jest ograniczany ani zgłaszany przez tę warstwę, a jego
SYN trafiają do wspólnej kolejki inspekcji.

Stan jest ograniczony: na adres docelowy rozmiarem sieci chronionych (najwyżej 4096 adresów)
i średnio 64 portami mostu na adres, na źródło rozmiarem `source_set_size` i czasem 10 s. Gdy zalew z fałszywych adresów zapełni
zbiór źródeł, nadal działa limit adresu docelowego. Pełny zbiór dowodów (`offenders`) nie
wyłącza limitu: brakuje wtedy tylko adresów w zdarzeniu.

Pełny zbiór źródeł spowalnia każdy odczyt liczników, bo `nft` 1.0.9 przegląda przy tym całą
tabelę. Limity w jądrze działają bez zmian. Pomiar przy limicie usługi 25% rdzenia:
1,2 s na odczyt przy 16 384 źródłach i 6,5 s przy 65 536. Większy zbiór ma sens tylko z większym
`CPUQuota`.

Usługa `cs-public0-guard.service` niczego nie blokuje. Czyta liczniki, zapisuje metryki
i zdarzenia oraz co minutę sprawdza, czy nikt nie zmienił tabeli. Po jej zatrzymaniu limity
w jądrze działają dalej.

## Konfiguracja

```json
{
  "schema": "cs-public0-guard-v1",
  "mode": "observe",
  "bridge": "public0",
  "sensor_id": "kvm-example",
  "protected_networks": ["203.0.113.0/24"],
  "state_directory": "/var/lib/cs-public0-guard",
  "metrics_file": "/var/lib/node_exporter/cs_public0_guard.prom",
  "event_log": "/var/lib/cs-public0-guard/events.jsonl",
  "sample_seconds": 2,
  "quiet_seconds": 60,
  "source_set_size": 16384,
  "limits": {
    "tcp_source": {"rate": 300, "burst": 300},
    "tcp_new": {"rate": 1000, "burst": 2000},
    "udp": null,
    "icmp": null,
    "fragment": null
  },
  "tcp_limit_exempt": [{"address": "203.0.113.20", "port": 443}]
}
```

Progi są przykładem, nie zaleceniem. `burst` musi wynosić co najmniej tyle co `rate`.
`tcp_limit_exempt` jest opcjonalne: najwyżej 64 pary, adres musi należeć do `protected_networks`.
Zmiana trybu, progu, sieci lub wyjątku podmienia całą tabelę jedną transakcją i zeruje jej liczniki.

## Metryki i zdarzenia

Metryki `cs_public0_guard_*` mają etykietę `dst` z własnym adresem chronionym. Adresów źródeł
nie zawierają. Najważniejsze: `peak_packets_per_second{class,dst}` (szczyt z ostatniej minuty,
podstawa do ustalania progów), `excess_packets_total{limit,dst}`,
`last_excess_timestamp_seconds{limit,dst}` (do alertu), `bytes_total{class="all",dst}`,
`kernel_table_conforms` i `last_sample_timestamp_seconds` (do alertu o awarii).

Każde przekroczenie to dwa zdarzenia w `events.jsonl`: `start` i `end`. Zdarzenie `start`
dla nowych połączeń TCP podaje liczbę źródeł i do 10 przykładowych adresów. Przy zalewie
adresy mogą być sfałszowane. Bez limitu `tcp_source` zdarzenie nie zawiera źródeł, bo nikt ich
nie zapisuje. Zatrzymanie usługi kończy trwające przekroczenia zdarzeniem `end` z polem
`interrupted`; po awarii procesu zdarzenia `end` nie ma.

Liczniki obejmują pakiety przechodzące przez most i zaczynają od zera po każdym starcie usługi.
Ramka skopiowana na kilka portów liczy się raz.

## Instalacja i wycofanie

`ansible/guard.yml` działa na jednym jawnie podanym hoście i przyjmuje tylko plik zgodny
z przypiętym SHA-256. Nieudany odbiór sam zatrzymuje usługę i usuwa tabelę. Gdy przerwie się sam
playbook (np. zerwane połączenie), usługa i tabela zostają: w `enforce` uruchom go wtedy ponownie
albo wycofaj.

- Wycofanie: `cs_public0_guard_enable=false` zatrzymuje usługę i usuwa własną tabelę razem
  z limitami. Innych tabel nie dotyka.
- Ręcznie na hoście: `traffic_guard.py withdraw --config /etc/cs-public0/guard.json` po
  zatrzymaniu usługi.
- Kontrola: `traffic_guard.py verify --config …` porównuje tabelę z konfiguracją.

## Testy

- `tests/test_traffic_guard.py`: kontrakt konfiguracji, reguły, wyjątki, epizody, metryki.
- `tests/integration/guard.py` (root, pusty netns): prawdziwe jądro i cztery hosty z TCP.
  Podczas zalewu sąsiedni adres i trwające połączenie działają, limity przepuszczają tyle, ile
  powinny, wyjątek działa tylko dla swojego adresu i portu, ramki kopiowane na wszystkie porty
  liczą się raz, pełne zbiory źródeł nie zatrzymują
  ruchu ani nie wyłączają limitów, a wycofanie usuwa całą warstwę. To test działania, nie
  wydajności. Na sensorze uruchamiaj wyłącznie przez
  `systemd-run --wait --pipe --property=PrivateNetwork=yes python3 -B tests/integration/guard.py`.
