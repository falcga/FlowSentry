# Обнаружение интерактивных и автоматизированных Reverse Shell по метаданным сетевых потоков без использования DPI: научный обзор и практические подходы

## Аннотация

Рост массового применения шифрования сетевого трафика (TLS 1.3, SSH, HTTPS) и непрерывное увеличение пропускной способности корпоративных сетей сделали классический глубокий анализ пакетов (Deep Packet Inspection, DPI) либо экономически и вычислительно нецелесообразным, либо полностью неэффективным из-за невозможности инспектировать зашифрованную полезную нагрузку. В этой связи перед службами информационной безопасности и центрами мониторинга (SOC) встает задача выявления вредоносной активности на основе анализа **метаданных сетевых потоков**, генерируемых межсетевыми экранами и маршрутизаторами в форматах NetFlow, IPFIX, sFlow или агрегированных журналов брандмауэра.

Организация обратного соединения (Reverse Shell) или внедрение диалогового агента управления (Command and Control, C2) представляют собой критическую фазу продвижения атаки в рамках модели Cyber Kill Chain, обеспечивая нарушителю закрепление в системе и возможность выполнения произвольных команд. Несмотря на то что содержимым пакетов может являться зашифрованный или обфусцированный бинарный поток, сам процесс взаимодействия между зараженным узлом и внешним управляющим сервером неизбежно формирует устойчивые поведенческие, объемные и временные аномалии в метаданных соединения.

---

## 1. Теоретические основы и проблематика детектирования без DPI

Сетевой поток (flow) в контексте журналов межсетевых экранов и протокола NetFlow фиксируется как агрегированная последовательность пакетов, проходящих через точку наблюдения за определенный временной интервал и обладающих общим комбинаторным ключом из пяти параметров (**5-tuple**):
- IP-адрес источника;
- IP-адрес назначения;
- порт источника;
- порт назначения;
- транспортный протокол.

Межсетевые экраны и специализированные экспортеры фиксируют исключительно агрегированные метрики: временные метрики начала и окончания сессии, объемы переданных байт и пакетов в обоих направлениях, флаги TCP-соединения и причины его закрытия.

Фундаментальная сложность выявления Reverse Shell без применения DPI заключается в том, что передаваемые команды и ответы от них генерируют крайне малый объем сетевого трафика, который легко теряется на фоне фонового веб-серфинга или системных коммуникаций. Тем не менее сетевая активность Reverse Shell делится на два основных поведенческих шаблона, каждый из которых оставляет характерный след в метаданных.

### 1.1. Интерактивный Reverse Shell

Первый шаблон представляет собой **интерактивный Reverse Shell**, управляемый оператором-человеком. Данный режим характеризуется:
- **Асимметричностью объема данных**;
- Наличием задержки ввода, известной как **«время обдумывания»** (thought time).

Команды оператора передаются в виде одиночных или небольших пакетов, за которыми следует пауза, пока человек анализирует результат и вводит новую команду. Ответы от жертвенной системы передаются пакетами, размер которых напрямую пропорционален объему вывода консоли.

### 1.2. Автоматизированный Reverse Shell (C2 Beacon)

Второй шаблон включает **автоматизированный Reverse Shell** или C2-агент (C2 Beacon), выполняющий периодические подключения (check-in) к управляющему серверу для получения заданий. Такие подключения характеризуются строгой математической структурой распределения межпакетных интервалов и узким диапазоном объемов передаваемых данных, что связано с выполнением однотипных программных циклов.

---

## 2. Академические исследования и патентный ландшафт

Современная научная периодика и патентные реестры предлагают ряд подходов к выявлению удаленного управления без анализа содержимого пакетов, опираясь на методы временного анализа (temporal analysis), статистической теории и машинного обучения.

### 2.1. Метод ETDetector

В исследовании *«An Exploit Traffic Detection Method Based on Reverse Shell»* представлена система **ETDetector**, ориентированная на выявление трафика эксплойтов и обратных шеллов на этапе исполнения шелл-кода. Авторы исходят из того, что успешная эксплуатация уязвимостей в подавляющем большинстве случаев завершается инициализацией Reverse Shell из-за особенностей сетевой изоляции внутренних сегментов.

**Ключевой научный вклад** работы заключается в извлечении сфокусированного набора признаков (fusion information feature), в основе которого лежит последовательность задержек между пакетами (packet delay sequence). Использование алгоритма деревьев решений (Decision Tree) на основе признаков времени обдумывания позволило выявлять сессии Reverse Shell с высокой точностью.

В условиях, когда доля трафика Reverse Shell падала до **1/300** от общего объема, показатели F1-score и F2-score снижались незначительно (менее чем на **0.05**), при этом среднее время обучения и работы модели сокращалось на **90%** по сравнению с моделями, обрабатывающими полные дампы трафика. Дополнительно в рамках ETDetector реализован алгоритм реконструкции сессионных связей, позволяющий сопоставлять сессию доставки эксплойта с последующей сессией Reverse Shell.

### 2.2. Временной анализ NetFlow для ML-NIDS

В исследовании *«Temporal Analysis of NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems»* доказана ключевая роль временных признаков в задачах классификации сетевых атак. Авторы модернизировали общедоступные тестовые наборы данных NIDS, обогатив стандартные записи NetFlow метриками межпакетных интервалов (Inter-Arrival Time, IAT) и длительности сессий.

В работе предложен подход к представлению сетевого трафика в виде **частотно-временных сигналов** (Time-Frequency Signal Representations, TFSP), заимствованный из теории обработки сигналов. Было продемонстрировано, что сессии C2 и обратных шеллов формируют уникальные визуальные и спектральные паттерны в частотно-временной области, что позволяет алгоритмам машинного обучения классифицировать их с высокой точностью без доступа к незашифрованному содержимому пакетов.

### 2.3. Патентованный метод компании Salesforce (US Patent US20170339166A1)

Патент *«Detecting unauthorized access to a network resource from an external network»* защищает метод выявления несанкционированных обратных соединений (Reverse SSH / Shell) в корпоративных сетях. Метод основан на анализе последовательностей направления передачи пакетов (transmission directions) и их относительном размере (payload sizes).

Система фиксирует факт создания исходного исходящего соединения, после чего отслеживает специфический паттерн обмена пакетами, характерный для приглашения командной строки конкретной операционной системы. Сопоставление текущей последовательности с эталонными шаблонами позволяет выявлять факты передачи управления внешнему узлу даже при условии использования стойкого TLS-шифрования.

### 2.4. Оценка телеметрической полноты стандартов (Проект SETC)

В рамках исследования полноты телеметрии при эксплуатации 50 различных уязвимостей типа RCE (на примере CVE-2014-6271 Shellshock) исследователи провели оценку обнаруживающей способности стандартизированных сетевых логов.

Анализ показал, что сетевые логи формата NetFlow полностью упускают сигнатуры начальной эксплуатации, находящиеся в HTTP-заголовках, и имеют **0%** видимости событий создания процессов на хосте. Однако на этапе установления Command and Control (выход на порт 4444) стандартизированные сетевые логи обеспечивают **100%** полноту телеметрии, фиксируя аномальные исходящие потоки и давая возможность однозначно идентифицировать компрометацию хоста по метаданным сетевого уровня.

---

## 3. Сравнительный анализ академических подходов

| Исследование или патент | Анализируемые метаданные и признаки | Математический или ML-аппарат | Ключевые результаты и особенности |
| :--- | :--- | :--- | :--- |
| **ETDetector** | Последовательность задержек пакетов, временные связи сессий | Деревья решений (Decision Tree), бисекция K-Means | Повышение точности на 50% по сравнению с RNN, устойчивость к шифрованию, сокращение времени анализа на 90% |
| **Temporal NetFlow Analysis** | Межпакетный интервал (IAT), длительность потока | Частотно-временные сигналы (TFSP), Signal Processing | Выявление уникальных спектральных паттернов вредоносных потоков без инспекции содержимого |
| **US Patent US20170339166A1** | Направление передачи пакетов, относительный размер полезной нагрузки | Сопоставление с поведенческими шаблонами OS | Выявление передачи управления командной строки по характерным академическим профилям обмена |
| **SETC Framework** | Параметры исходящего TCP-потока (5-tuple, объем, длительность) | Корреляция этапов kill-chain, RAG/LLM-анализ телеметрии | Доказана 100% полнота обнаружения фазы C2 на уровне стандартизированных сетевых логов |

---

## 4. Сигнатурно-поведенческие и математические признаки в метаданных

Конструирование признаков (Feature Engineering) для обнаружения Reverse Shell без DPI основывается на выделении временных и объемных показателей из сетевых логов.

### 4.1. Временные метрики

Временные характеристики отражают динамику взаимодействия между узлами и определяют степень автоматизации потока.

Главным показателем является **межпакетный интервал**:  
$\Delta t = t_{i+1} - t_i$

Для анализа маякования C2-агентов вычисляется **коэффициент джиттера** (Jitter Ratio) $J$, который математически описывается через отношение стандартного отклонения к среднему значению временных интервалов:

$$J = \frac{\sigma_{\Delta t}}{\mu_{\Delta t}}$$

Для автоматизированных C2-биконов с настроенным таймером сна значение $J$ стремится к нулю или находится в диапазоне **0.1–0.25**, в то время как для пользовательского веб-трафика характерна высокая хаотичность ($J > 0.8$).

Для обнаружения скрытых периодических сигналов в условиях искусственно добавленного джиттера применяется **быстрое преобразование Фурье (FFT)** и **автокорреляционная функция (ACF)**. Преобразование Фурье переводит последовательность временных меток сессий из временной области в частотную, определяя доминирующие частоты опроса C2-сервера.

### 4.2. Объемно-пространственные метрики

Объемные параметры характеризуют распределение размера переданной информации.

Интерактивная работа в консоли создают специфическое соотношение объемных показателей. **Метрика асимметрии объемов** $R_{\text{bytes}}$ определяется как соотношение исходящих и входящих байт:

$$R_{\text{bytes}} = \frac{\text{Bytes}_{\text{sent}}}{\text{Bytes}_{\text{received}}}$$

В сессиях Reverse Shell значение $\text{Bytes}_{\text{sent}}$ (вывод команд с жертвы) часто существенно превышает $\text{Bytes}_{\text{received}}$ (короткие вводимые команды), создавая аномальный коэффициент асимметрии по сравнению с обычным загрузочным HTTP/HTTPS-трафиком.

В случае автоматизированных C2-агентов размер сообщений о проверке наличия команд является жестко фиксированным. **Стандартное отклонение размера байт** в сессиях $\sigma_{\text{bytes}}$, вычисляемое для конкретной пары адресов, стремится к минимальным значениям, формируя узкий распределительный диапазон.

### 4.3. Сводная таблица метрик

| Название метрики | Формула / Способ расчета | Значение для легитимного трафика | Значение для Reverse Shell / C2 |
| :--- | :--- | :--- | :--- |
| **Коэффициент джиттера (Jitter)** | $J = \frac{\sigma_{\Delta t}}{\mu_{\Delta t}}$ | Высокое ($J > 0.8$, естественные паузы) | Низкое ($J < 0.25$, программный таймер) |
| **Спектральная плотность (FFT)** | $P(f) = \Vert{}\mathcal{F}\{\Delta t\}\Vert{}^2$ | Равномерный спектральный шум | Четкие дельта-пики на частоте опроса |
| **Отклонение размера потока** | $\sigma_{\text{bytes}} = \sqrt{\frac{1}{N}\sum(S_i - \bar{S})^2}$ | Высокая вариативность объемов | Минимальный разброс размеров пакетов |
| **Коэффициент асимметрии** | $R_{\text{bytes}} = \frac{\text{Bytes}_{\text{sent}}}{\text{Bytes}_{\text{received}}}$ | $R \ll 1$ при загрузке данных с сервера | $R \gg 1$ при выводе данных из консоли |
| **Продолжительность сессии** | $T_{\text{session}} = t_{\text{end}} - t_{\text{start}}$ | Короткая сессия либо штатное закрытие | Аномально длинное удерживаемое соединение |

---

## 5. Открытые инструменты и проекты на GitHub

В сообществе разработчиков систем обнаружения вторжений создано несколько открытых проектов, реализующих выявление Reverse Shell и C2 по метаданным трафика без применения DPI.

### 5.1. RITA (Real Intelligence Threat Analytics)

Инструмент **RITA**, разработанный компанией Active Countermeasures, предназначен для поиска следов C2-маякования и DNS-туннелирования по логам сетевых потоков Zeek или NetFlow. RITA обрабатывает записи логов, группирует их по парам узлов и вычисляет статистические гистограммы распределения интервалов сна (sleep) и коэффициентов джиттера. На основе оценки стандартного отклонения размера байт в сессиях система формирует рейтинг угроз, ранжируя подозрительные исходящие соединения по степени их математической регулярности.

### 5.2. parrot-c2 и c2-mini

Проекты **parrot-c2** и **c2-mini**, созданные исследователем Abhishek-s-kumar, представляют собой платформы реального времени для обнаружения C2-биконов. Решения принимают метаданные сетевых потоков, сохраняют их в базе данных PostgreSQL и применяют математические алгоритмы обработки сигналов. Использование быстрого преобразования Фурье (FFT), автокорреляции и энтропийного анализа позволяет выявлять скрытые каналы управления, даже если они маскируются путем добавления случайного времени ожидания.

### 5.3. recurrence-detection-framework

Модульный фреймворк **recurrence-detection-framework**, разработанный mrcord77, предназначен для обнаружения детерминированного и непериодического C2-планирования. В основу инструмента положена математическая теорема о потолке (ceiling theorem proof), позволяющая находить рекуррентные структуры в таймингах сетевых соединений. Фреймворк включает пять валидированных детекторов, способных фиксировать сложные, динамически меняющиеся схемы опроса управляющих серверов.

### 5.4. floq

Утилита **floq** от разработчика copyleftdev использует спектральный анализ Флоке (Floquet spectral analysis), заимствованный из теории квантового хаоса, для обнаружения C2-маякования в метаданных трафика. Программа написана на языке Zig, обладает высокой производительностью и анализирует входящие логи в форматах OpenTelemetry JSONL или PCAP, определяя периодические сигналы в кажущемся хаотичным сетевом трафике.

### 5.5. C2-Profiler и netbeacon

Специализированный инструмент **C2-Profiler** от mazen91111 фокусируется на профилировании сетевого поведения известных фреймворков (Cobalt Strike, Metasploit, Sliver, Havoc) на основе сопоставления структуры сессий и параметров взаимодействия. Для отладки и тестирования таких систем используется проект **netbeacon** от adulau, позволяющий генерировать подписанные UDP-биконы с управляемыми задержками и проверять точность конвейеров сбора и анализа метаданных.

---

## 6. Практическая архитектура выявления и интеграция в SIEM и NIDS

Для построения производственной системы обнаружения Reverse Shell по логам брандмауэра без DPI применяется многоуровневый конвейер обработки данных.

### 6.1. Конвейер обработки сетевой телеметрии

1. **Сбор и нормализация**  
   На первом этапе конвейера выполняется сбор и первичная нормализация логов брандмауэра, маршрутизаторов (NetFlow v9/IPFIX) или сетевых сенсоров (Zeek). Данные агрегируются по пятикомпонентному ключу (5-tuple) за фиксированные временные окна (например, 5 или 15 минут).

2. **Фильтрация**  
   На этапе фильтрации из потока исключаются доверенные направления трафика, такие как крупные CDN-сети, внутренние сервисы точного времени (NTP) и публичные DNS-резолверы, обладающие естественным периодическим поведением.

3. **Расчет метрик**  
   Для каждого агрегированного потока вычисляются математические показатели: коэффициент джиттера $J$, спектральная плотность Фурье, стандартное отклонение объемов $\sigma_{\text{bytes}}$ и коэффициент асимметрии $R_{\text{bytes}}$.

4. **Классификация**  
   Сформированный вектор признаков передается в предобученную модель деревьев решений (по подходу ETDetector) или сравнивается с порогами аналитических правил SIEM. При обнаружении аномалий формируется инцидент с привязкой к фазам MITRE ATT&CK (Execution, Command and Control).

### 6.2. Сигнатурные эвристики и интеграция с EQL и Sigma

Хотя логи брандмауэра не содержат текста команд, они позволяют применять эвристические правила аналитики на основе параметров сессий.

**Пример EQL-запроса** для поиска аномальных удерживаемых соединений с преобладанием исходящего трафика в Elastic SIEM:

```eql
sequence by source.ip, destination.ip with maxspan=1h
  [ network where event.type == "start"
    and network.direction == "egress"
    and destination.port not in (80, 443, 53, 123) ]
  [ network where event.type == "end"
    and sequence.packets_sent > 10
    and (sequence.bytes_sent / sequence.bytes_received) > 3.0 ]
```

На уровне Sigma-правил выявление инфраструктуры взаимодействия с клиентами типа DevTunnels или Cloudflared, используемыми для проброса Reverse Shell, осуществляется путем анализа DNS-запросов и исходящих IP-подключений к специализированным доменам верхнего уровня, фиксируемым брандмауэром. На хостовом уровне для корреляции с сетевыми событиями применяются правила Sigma, выявляющие запуски интерпретаторов (Perl, PowerShell, Netcat) с ключами перенаправления ввода-вывода (`-e /bin/sh`, `TcpClient`).

---

## Заключение

Выявление интерактивных и автоматизированных Reverse Shell по метаданным сетевых потоков без использования технологий DPI является научно обоснованной и практически реализуемой задачей. Анализ асимметрии объема данных, распределения межпакетных интервалов, спектральной плотности Фурье и коэффициента джиттера позволяет идентифицировать каналы управления, скрытые внутри зашифрованных транспортных протоколов.

Практическая ценность данного подхода заключается в возможности масштабирования на высоких скоростях передачи данных и соблюдении конфиденциальности пользовательской информации. Интеграция описанных математических моделей и открытых инструментов в существующие SIEM-системы позволяет обнаружить присутствие нарушителя в сети на фазе Command and Control до момента нанесения существенного ущерба инфраструктуре.

---

## Список источников

Ниже приведены все источники, использованные при подготовке данного обзора.

### Научные публикации и препринты

1. **Temporal Analysis of NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems**  
   *Источник:* arXiv  
   [https://arxiv.org/pdf/2503.04404](https://arxiv.org/pdf/2503.04404)  
   [https://arxiv.org/html/2503.04404v1](https://arxiv.org/html/2503.04404v1)

2. **An Exploit Traffic Detection Method Based on Reverse Shell**  
   *Источник:* MDPI (Applied Sciences)  
   [https://www.mdpi.com/2076-3417/13/12/7161](https://www.mdpi.com/2076-3417/13/12/7161)

3. **Beyond Collection: Measuring the Detection Efficacy of Modern Security Logging Standards**  
   *Источник:* arXiv  
   [https://arxiv.org/html/2605.05531v1](https://arxiv.org/html/2605.05531v1)

4. **Learning State Machines to Monitor and Detect Anomalies on a Kubernetes Cluster**  
   *Источник:* arXiv  
   [https://arxiv.org/pdf/2207.12087](https://arxiv.org/pdf/2207.12087)

5. **A systematic literature review of cyber-security data repositories and performance assessment metrics for semi-supervised learning**  
   *Источник:* PMC (PubMed Central)  
   [https://pmc.ncbi.nlm.nih.gov/articles/PMC10079755/](https://pmc.ncbi.nlm.nih.gov/articles/PMC10079755/)

6. **arXiv:2305.00550v1 [cs.CR] 30 Apr 2023**  
   *Источник:* arXiv  
   [https://arxiv.org/pdf/2305.00550](https://arxiv.org/pdf/2305.00550)

7. **Applying Generative Machine Learning to Intrusion Detection: A Systematic Mapping Study and Review**  
   *Источник:* Haipeng Cai (chapering.github.io)  
   [https://chapering.github.io/pubs/csur24james.pdf](https://chapering.github.io/pubs/csur24james.pdf)

8. **Intrusion Detection in Internet of Things Systems: A Review...**  
   *Источник:* MDPI (Sensors)  
   [https://www.mdpi.com/1424-8220/22/10/3744](https://www.mdpi.com/1424-8220/22/10/3744)

9. **Survey of intrusion detection systems: techniques, datasets and challenges**  
   *Источник:* ResearchGate  
   [https://www.researchgate.net/publication/334533397_Survey_of_intrusion_detection_systems_techniques_datasets_and_challenges](https://www.researchgate.net/publication/334533397_Survey_of_intrusion_detection_systems_techniques_datasets_and_challenges)

10. **AI@NTDS: AN AI-POWERED NETWORK THREAT DETECTION**  
    *Источник:* IJSDR  
    [https://ijsdr.org/papers/IJSDR2604352.pdf](https://ijsdr.org/papers/IJSDR2604352.pdf)

### Патенты

11. **US Patent US20170339166A1 - Reverse shell network intrusion detection**  
    *Источник:* Google Patents  
    [https://patents.google.com/patent/US20170339166A1/en](https://patents.google.com/patent/US20170339166A1/en)

### Аналитические статьи и руководства

12. **The Jitter-Trap: How Randomness Betrays the Evasive**  
    *Источник:* Varonis  
    [https://www.varonis.com/blog/jitter-trap](https://www.varonis.com/blog/jitter-trap)

13. **What is C2 Beaconing? Definition & Prevention**  
    *Источник:* ExtraHop  
    [https://www.extrahop.com/resources/attacks/c-c-beaconing](https://www.extrahop.com/resources/attacks/c-c-beaconing)

14. **Enterprise Scale C2 Beacon Detection with Unsupervised ML and KQL — Part 2**  
    *Источник:* Bluraven  
    [https://book.bluraven.io/threat-hunting-and-detection/command-and-control/enterprise-scale-c2-beacon-detection-with-unsupervised-ml-and-kql-part-2](https://book.bluraven.io/threat-hunting-and-detection/command-and-control/enterprise-scale-c2-beacon-detection-with-unsupervised-ml-and-kql-part-2)

15. **Malware of the Day - Understanding C2 Beacons - Part 2 of 2**  
    *Источник:* Active Countermeasures  
    [https://www.activecountermeasures.com/malware-of-the-day-understanding-c2-beacons-part-2-of-2/](https://www.activecountermeasures.com/malware-of-the-day-understanding-c2-beacons-part-2-of-2/)

16. **Beacon as You've Never Seen it Before**  
    *Источник:* DbgMan  
    [https://0xdbgman.github.io/posts/beacon-as-youve-never-seen-it-before/](https://0xdbgman.github.io/posts/beacon-as-youve-never-seen-it-before/)

17. **Detecting Cobalt Strike beacons in NetFlow data**  
    *Источник:* SNE Master Research Projects  
    [https://rp.os3.nl/2019-2020/p29/report.pdf](https://rp.os3.nl/2019-2020/p29/report.pdf)

18. **Elastic Detection Rules Reference**  
    *Источник:* Elastic  
    - [Potential Meterpreter Reverse Shell](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/execution_shell_via_meterpreter_linux)  
    - [Potential Reverse Shell Activity via Terminal](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/cross-platform/execution_revershell_via_shell_cmd)  
    - [Reverse Shell Created via Named Pipe](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/_deprecated/execution_reverse_shell_via_named_pipe)

### Репозитории и инструменты (GitHub)

19. **Infosec_Reference (Threat Hunting Draft)**  
    [https://github.com/rmusser01/Infosec_Reference/blob/master/Draft/L-SM-TH.md?plain=1](https://github.com/rmusser01/Infosec_Reference/blob/master/Draft/L-SM-TH.md?plain=1)

20. **Issue: Add skill/extension security scanning pipeline**  
    [https://github.com/openclaw/openclaw/issues/11014](https://github.com/openclaw/openclaw/issues/11014)

21. **Beacondetection: Beacon detection from PCAP**  
    [https://github.com/LeendertD/Beacondetection](https://github.com/LeendertD/Beacondetection)

22. **netbeacon - monitoring your network capture**  
    [https://github.com/adulau/netbeacon](https://github.com/adulau/netbeacon)

23. **Anthropic-Cybersecurity-Skills (Network Traffic Analysis)**  
    [https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/skills/analyzing-network-traffic-of-malware/SKILL.md](https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/skills/analyzing-network-traffic-of-malware/SKILL.md)

24. **pcap-hunter: AI-assisted threat-hunting workbench**  
    [https://github.com/ninedter/pcap-hunter](https://github.com/ninedter/pcap-hunter)

25. **Issues · activecm/rita**  
    [https://github.com/activecm/rita/issues](https://github.com/activecm/rita/issues)

26. **elastic-detection-lab**  
    [https://github.com/chan2git/elastic-detection-lab](https://github.com/chan2git/elastic-detection-lab)

### Правила Sigma

27. **Sigma Rules for DNS Query (Cloudflared / DevTunnels)**  
    - [Cloudflared Communication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/dns_query/dns_query_win_cloudflared_communication.yml)  
    - [DevTunnels Communication](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/dns_query/dns_query_win_devtunnels_communication.yml)

28. **Sigma Rules for Process Creation (Linux)**  
    - [Perl Reverse Shell](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_perl_reverse_shell.yml)  
    - [Netcat Reverse Shell](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_netcat_reverse_shell.yml)  
    - [Xterm Reverse Shell](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_xterm_reverse_shell.yml)  
    - [Suspicious Reverse Shells (Built-in)](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/builtin/lnx_shell_susp_rev_shells.yml)

29. **Sigma Rules for Process Creation (Windows)**  
    - [PowerShell Reverse Shell Connection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_reverse_shell_connection.yml)  
    - [Ruby Inline Command Execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_ruby_inline_command_execution.yml)

### Дополнительные материалы

30. **Detection.FYI - Elastic Language Guide**  
    [https://detection.fyi/language/elastic/](https://detection.fyi/language/elastic/)

31. **GitHub Topics**  
    - [beacon-detection](https://github.com/topics/beacon-detection)  
    - [beacon-detection (Python)](https://github.com/topics/beacon-detection?l=python)  
    - [pcap-analysis (Forks)](https://github.com/topics/pcap-analysis?l=python&o=desc&s=forks)  
    - [pcap-analysis (Stars)](https://github.com/topics/pcap-analysis?l=python&o=desc&s=stars)

32. **SigmaHQ Workflow: Goodlog Tests**  
    [https://github.com/SigmaHQ/sigma/actions/workflows/goodlog-tests.yml](https://github.com/SigmaHQ/sigma/actions/workflows/goodlog-tests.yml)

33. **Sigma Rule: AWS CloudTrail Security Group Change**  
    [https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_security_group_change_ingress_egress.yml](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_security_group_change_ingress_egress.yml)

34. **ResearchGate: An Exploit Traffic Detection Method Based on Reverse Shell**  
    [https://www.researchgate.net/publication/371645331_An_Exploit_Traffic_Detection_Method_Based_on_Reverse_Shell](https://www.researchgate.net/publication/371645331_An_Exploit_Traffic_Detection_Method_Based_on_Reverse_Shell)
