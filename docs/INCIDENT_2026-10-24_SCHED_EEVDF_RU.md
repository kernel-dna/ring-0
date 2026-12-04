# Инцидент 12–24 октября 2026: остановка vCPU веб-хоста, oops в `pick_next_task_fair`

> Разбор отказов `ring-0.sh`. Единственное падение, для которого есть дамп ядра, —
> 24 октября. Предыдущие остановки снаружи выглядят так же, но oops с них не снят.
> Запись сделана 25 октября 2026 по netconsole, `System.map` и дизассемблеру
> `vmlinuz-6.8.0-1066-aws`.

Хост, на котором это происходило: веб, `ubuntu@3.69.61.160`, инстанс
`i-0e462cee65a316638`, t2.small, eu-central-1a, Elastic IP `3.69.61.160`,
private `172.31.25.131`. Xen HVM, 1 vCPU (Xeon E5-2686 v4), диска `xvda` (blkfront),
`eth0`, шлюз `172.31.16.1`. Командная строка ядра:
`console=tty1 console=ttyS0 nvme_core.io_timeout=4294967295 panic=-1`.

PMU нет (`NMI watchdog: Perf NMI watchdog permanently disabled`), `/dev/watchdog` нет,
серийной консоли Nitro нет. Соседний хост Elastic (`3.127.231.182`, ядро
`6.17.0-1017-aws`) за всё это время не зависал.

## 1. Хронология

Все времена UTC. «Жил» — от загрузки до смерти. «Темно» — пока инстанс не включили
вручную. Само оно не перезагружалось.

| # | Умер | Подняли | Жил | Как подняли | Дамп |
|---|------|---------|-----|-------------|------|
| 1 | 2026-10-12 01:11 | 05:29 | ~4ч 17м темноты | reboot | нет |
| 2 | 2026-10-13 12:13 | 19:16:54 | ~30ч 44м, потом ~7ч темноты | stop-start | нет |
| 3 | 2026-10-14 04:08 | 09:18:19 | ~8ч 51м, потом ~5ч темноты | reboot | нет |
| 4 | 2026-10-17 03:03:15 | 05:32:18 | 65ч 45м | reboot | нет |
| 4b | 2026-10-17 19:49 (journal 19:48:46, printk uptime 51427.9 с) | 2026-10-18 12:45:17 | 14ч 17м, потом ~17ч темноты | start | serial: task + `sched_debug`, обрыв на `cfs_rq[0]:/autogroup-1` / `.exec_clock`. curr pid 600, `nr_running` 2, `nr_uninterruptible` 0 |
| 5 | 2026-10-19 21:32:28 (printk 118031.25 с; journal 21:31:39; elastic 21:32:10; последний снимок 21:32:13) | 2026-10-20 07:03:41 | 32ч 46м, ~9.5ч темноты | stop | VGA: curr pid 461, `nr_running` 5, тот же обрыв на `.exec_clock`. Pid 461 — молчаливый python между crypto (460) и ebpf (462) |
| 6 | 2026-10-20 10:16:53 | 11:52:25 | 3ч 13м, ~1ч 35м темноты | restart | нет, только boot banner |
| 7 | 2026-10-20 23:35:09 journal / 23:35:26 elastic / счётчики до 23:35:30 | 2026-10-21 05:36:48 | 11ч 43м, ~6ч темноты | start | нет |
| 8 | 2026-10-23 04:45:56 journal (elastic 04:45:57, счётчики до 04:46:00, gauge плоские до ~04:50) | 2026-10-23 08:39:52 | 47ч 09м (загрузка 21 окт 05:36:48), ~3ч 53м темноты | reboot | нет. Следующая загрузка вычистила 3 orphan inode ext4 |
| 9 | 2026-10-24 ~11:02:17 | 2026-10-24 ~13:47, затем reboot в другое ядро в 13:54 | загрузка 23 окт 08:39, ~26ч | start, потом наш reboot | **есть.** Netconsole, oops ниже |

Ядро во всех этих загрузках, где оно проверялось, — `6.8.0-1066-aws`
(`#69~22.04.1-Ubuntu`, заголовок пакета 2026-10-07). Рядом в `/boot` лежат
`6.8.0-1063-aws` (на нём тот же инстанс простоял 27 суток, 13 сент – 10 окт, без
такого отказа) и `5.15.0-1028-aws`.

Общая внешняя картина каждой смерти:

- простой CPU около 83–88%, steal около 0.1–0.3%, iowait ≤ 0.2%, util `xvda` ≤ 0.4%,
  await около 1 мс, PSI 0, blocked 0, MemAvailable ровный;
- проверка инстанса EC2 падает (1/2), проверка гипервизора остаётся зелёной;
- SSH по таймауту, не «connection refused» (refused бывает в ранней загрузке и при остановке);
- в journal нет `hung_task`, oops, soft lockup, panic, ACPI, `poweroff`, `reboot.target`;
  журнал обрывается на обычной строке;
- `panic=-1` машину сам не поднимает.

Октябрьский ext4 `recovery required` и orphan inode — следствие жёсткой остановки
на предыдущей смерти, не причина следующей.

## 2. Что исключено

По метрикам Grafana (Alloy → Grafana Cloud, ряд `instance=ip-172-31-25-131`) и по
journal/Elastic это не выглядит как:

- нехватка CPU credits, EBS burst, гостевой OOM, насыщение диска или сети;
- один больной гипервизор как единственное объяснение: UUID инстанса
  `ec2a8a09-7b8f-cf87-a1b9-6b71eb5d9d74` не менялся через stop-start, а картина
  повторялась;
- успешное вторжение: в разобранных загрузках успешная SSH-аутентификация только
  ключом владельца, остальное — сканеры;
- код сайта и gunicorn: процесс сайта не входит в ядро тем путём, которым падает
  `pick_next_task_fair`.

Последний цельный участок простоя перед смертью 23 октября (sar 04:30–04:40):
idle 84.67, steal 0.20, runq 4, blocked 0, `xvda` await 1.05 мс, util 0.14.
MemAvailable около 1.23 ГБ. Последние строки ядра той загрузки — `ptrace` gunicorn
самим собой (22 окт 19:09 / 19:12 и 23 окт 01:37), за часы до смерти.

Мгновенный запрос Prometheus «сейчас» после смерти пустой: ряд старше 5 минут
считается протухшим. Gauge (`node_load1`, `node_memory_MemAvailable_bytes`) ещё
около 5 минут рисуют последнее значение. Скорость по counter обрывается в момент
смерти. Это выглядит как «мониторинг ничего не показал», хотя ряд просто перестал
получать новые точки.

## 3. Дамп 24 октября

Единственная копия — на хосте Elastic:

`/var/log/kernel-ai-netconsole.log` (mode 640, приёмник
`kernel-ai-netconsole-recv.service`, `/usr/local/sbin/kernel-ai-netconsole-recv.py`,
UDP `172.31.44.198:6666`, пишет только датаграммы от `172.31.25.131`).

Отправитель: `kernel-ai-netconsole.service`, configfs `/sys/kernel/config/netconsole/web`,
`extended=1`, `6665@172.31.25.131/eth0` → `6666@172.31.44.198/02:f3:09:f3:f0:62`.
Уровень консоли 4, поэтому обычный printk приоритета ≥ 4 не уходит; panic вызывает
`console_verbose` и уходит. Кадры netpoll не видны в tcpdump на отправителе.

Файл замер на 14199 байтах, 239 строк. mtime не менялся при повторном `stat`.
Журнал на самом веб-хосте этот oops не содержит: printk дошёл до консоли синхронно,
journald записать его не успел.

Расширенный формат: `<level>,<seq>,<timestamp_us>,<cont>;message`.

- Проба: seq 2777, timestamp `84986524215`, стена `2026-10-24T08:16:17Z`,
  текст `kernel-ai netconsole probe 2026-10-24T08:16:17Z`.
- Oops: seq 2798, timestamp `94946710727`.
- Разница 9 960 186 512 мкс ≈ 2 ч 46 мин 0.2 с. Стена oops: **2026-10-24 11:02:17 UTC**.

Заголовок:

```text
BUG: kernel NULL pointer dereference, address: 00000000000000a0
#PF: supervisor read access in kernel mode
#PF: error_code(0x0000) - not-present page
Oops: 0000 [#1] SMP PTI
CPU: 0 PID: 614 Comm: kernel-ai-senso Not tainted 6.8.0-1066-aws #69~22.04.1-Ubuntu
Hardware name: Xen HVM domU, BIOS 4.11.amazon 08/24/2006
RIP: 0010:pick_next_task_fair+0x91/0x460
Code: 91 00 00 00 49 81 bd b0 02 00 00 20 99 50 94 75 60 4d 89 fe eb 27
      4c 89 f7 e8 6b b4 ff ff 84 c0 75 3f 4c 89 f7 e8 9f 06 ff ff
      <4c> 8b b0 a0 00 00 00 48 89 c3 4d 85 f6 0f 84 fc 00 00 00 49 8b 46
RSP: 0018:ffffcb7900b8b8a8 EFLAGS: 00010046
RAX: 0000000000000000 RBX: ffff897784c69600 RCX: 0000000000000000
RDX: 0000000000000000 RSI: 0000000000000000 RDI: 0000000000000000
RBP: ffffcb7900b8b8e8 R08: 0000000000000000 R09: 0000000000000000
R10: 0000000000000000 R11: 0000000000000000 R12: ffff8977fd6349c0
R13: ffff89778efe8000 R14: ffff897784c6ac00 R15: ffff8977fd634ac0
CR2: 00000000000000a0
```

Надёжная цепочка (кадры без `?`):

```text
pick_next_task_fair+0x91/0x460
pick_next_task+0x5d/0xbc0
__schedule+0x121/0x680
schedule+0x2c/0xf0
futex_wait_queue+0x67/0xa0
__futex_wait+0x155/0x1d0
futex_wait+0x74/0x120
do_futex+0x16d/0x230
__x64_sys_futex+0x95/0x200
x64_sys_call+0x117b/0x2480
do_syscall_64+0x89/0x180
entry_SYSCALL_64_after_hwframe+0x78/0x80
RIP: 0033:0x48dba3
ORIG_RAX: 0xca
RSI: 0x80
```

`0xca` — системный вызов 202, `futex`. `RSI = 0x80` — `FUTEX_WAIT | FUTEX_PRIVATE_FLAG`.
Пользовательский RIP `0x48dba3` — инструкция `syscall` внутри сенсора.

Дальше oops печатает `Kernel panic - not syncing: Fatal exception`, смещение KASLR
`Kernel Offset: 0x11800000 from 0xffffffff81000000`, и `panic_print` начинает список
задач (`systemd` pid 1 в `ep_poll`, `kthreadd`, rescuer-потоки, `rcu_tasks_rude`,
`rcu_tasks_trace` pid 14). На стеке `rcu_tasks_trace` файл кончается. До
`sched_debug` и до `emergency_restart()` выполнение не дошло, поэтому `panic=-1`
хост не перезагрузил.

Кадры с `?` — предыдущий выход из системного вызова, ещё лежавший на стеке:

```text
? __htab_map_lookup_elem+0x4e/0x70
? bpf_prog_9ae04401e5aef859_trace_sys_exit+0x3b/0x2da
? trace_call_bpf+0xd4/0x1a0
? perf_trace_run_bpf_submit+0x43/0xe0
? perf_trace_sys_exit+0xad/0xe0
? __traceiter_sys_exit+0x36/0x50
? syscall_exit_to_user_mode
```

`Comm: kernel-ai-senso` — имя `kernel-ai-sensor`, обрезанное до 15 символов
(`TASK_COMM_LEN - 1`). PID 614.

## 4. Какая инструкция и какое поле

Разбор снят с `/boot/vmlinuz-6.8.0-1066-aws` и `/boot/System.map-6.8.0-1066-aws`
(BTF того же образа). `pick_next_task_fair` в System.map: `0xffffffff81177bb0`.
Падающая инструкция — ровно `+0x91`:

```text
4c 8b b0 a0 00 00 00     mov r14, [rax+0xa0]
```

`RAX = 0`, поэтому CR2 = `0xa0`. Вызов непосредственно перед ней (`+0x8c`,
смещение `0xffff069f`) попадает в `pick_next_entity` байт в байт. Вызов перед
этим (`+0x80`) — `check_cfs_rq_runtime`; его результат в `AL` проверен, ветка
«runtime исчерпан» не взята. То есть это не троттлинг CFS bandwidth.

В BTF `struct sched_entity` (размер 256) поле `my_q` лежит на bit offset 1280,
то есть байт `0xa0`. Это `struct cfs_rq *`: очередь, которой владеет сущность
группы. Инструкция читает `se->my_q`, а `se` равен `NULL`.

Так устроен спуск по иерархии fair. `pick_next_task_fair` в цикле делает:

```c
se = pick_next_entity(cfs_rq);
cfs_rq = group_cfs_rq(se);   /* inline: return se->my_q; */
```

`group_cfs_rq` — это и есть `mov r14, [rax+0xa0]`, сразу за ним `test r14, r14`
и уход, если группы нет. Проверки `se == NULL` между вызовом и чтением `my_q` нет.

`R14` в дампе ещё старый: падающая инструкция его только собиралась перезаписать.
Перед вызовом было `mov rdi, r14`, так что `ffff897784c6ac00` — это `cfs_rq`,
который передали в `pick_next_entity`. `R13 = ffff89778efe8000` используется как
`rq` (сравнение по смещению `+0x2b0`).

## 5. Почему `pick_next_entity` вернула NULL

`pick_next_entity` (`0xffffffff811682e0`), после `call __fentry__`:

```text
mov rbx, [rdi+0x68]          ; cfs_rq->next
test rbx, rbx
je  pick_eevdf
mov rsi, [rbx+0x68]          ; next->vruntime
call vruntime_eligible       ; 0xffffffff81164130
test eax, eax
jne  return rbx              ; buddy eligible — вернуть его
call pick_eevdf              ; 0xffffffff81168120
mov  rbx, rax
return rbx                   ; проверки rax нет
```

Смещения по BTF `struct cfs_rq`: `next` на байт `0x68`, `curr` на `0x60`,
`nr_running` на `0x10`, `rb_leftmost` на `0x58` (внутри `tasks_timeline`).
У `sched_entity`: `deadline` `0x28`, `on_rq` `0x48`, `vruntime` `0x68`,
`vlag` `0x70`, `slice` `0x78`, `my_q` `0xa0`. Узел дерева `run_node` начинается
с байта `0x10`, поэтому `rb_entry` делается как `node - 0x10`.

`pick_eevdf` (`0xffffffff81168120`):

- берёт самую левую сущность (`rb_leftmost - 0x10`) и `cfs_rq->curr`;
- если `nr_running == 1`, сразу возвращает эту единственную сущность (или `curr`,
  если он `on_rq`), без проверки eligibility;
- иначе обнуляет локальный `best` и идёт по дереву. Кандидат попадает в `best`
  только после `vruntime_eligible == true`. Точка возврата читает этот `best`.
  Если eligible не нашлось ни у кого, наружу уходит ноль.

Падение возможно только на этой второй ветке: в очереди было **минимум две**
runnable-сущности fair, и `vruntime_eligible()` ответила «нет» каждой, включая
`curr`. Пустую очередь `pick_next_task_fair` отсекает раньше и уходит в idle,
до этого вызова дело не доходит.

`vruntime_eligible` сравнивает виртуальное время сущности со средним по очереди
(`avg_vruntime` / `avg_load`, с учётом `curr`, если он `on_rq`). Сущность имеет
право на процессор, только если её `vruntime` не убежал вперёд от среднего.
`vlag` — это отставание от среднего. Когда пересчёт веса закидывает `vruntime`
слишком далеко вперёд, eligible не остаётся никого, хотя `nr_running > 0`.

Известный механизм того же симптома — переполнение `vlag` в `reweight_eevdf()`
при смене веса (nice, `cpu.weight` cgroup, `sched_setattr`). Заплата
`1560d1f6eb6b` («sched/eevdf: Prevent vlag from going out of bounds in
reweight_eevdf()», Xuewen Yan, 2024-04-22) зажимает `vlag` в
`±max(2 * slice, 1 мс)`. В Ubuntu она есть с `linux-aws 6.8.0-1011` (LP #2068024)
и с `linux 6.8.0-38` (июль 2024). Тот же адрес `0xa0` и тот же `+0x91` описаны
в Ubuntu bug 2068615.

В **этом** билде заплата на месте. Отдельного символа `reweight_eevdf` нет, тело
вшито в `reweight_entity` (`0xffffffff81171a10`). На ветке, где сущность уже
стоит в очереди и `avg_vruntime != vruntime`, видно:

```text
vlag  = avg_vruntime - vruntime
limit = max(2 * se->slice, 0xf4240)    ; 0xf4240 = 1_000_000 нс
vlag  = clamp(vlag, -limit, limit)
```

`6.8.0-1066` новее `6.8.0-1011`, и ограничение в бинаре есть. Очередь всё равно
пришла в состояние «`nr_running > 1` и ни одной eligible». Это тот же сломанный
инвариант EEVDF, уже не в виде отсутствующего патча апреля 2024 года. Какой
более поздний путь снова делает все сущности ineligible, дамп не называет:
он обрывается до печати `vruntime` / `deadline` / `eligible` по задачам.

## 6. Роль сенсора

Поток сенсора был тем, кто отдал процессор. Он спал на своём futex, `schedule()`
пошёл выбирать следующую задачу и умер в этом выборе. Программа
`bpf_prog_9ae04401e5aef859_trace_sys_exit` в этот момент не писала состояние
планировщика: `trace_sys_exit` в `sensor/internal/bpf/sensor.bpf.c` делает
поиск и обновление BPF-карт, пишет в ringbuf, читает `comm` и `ktime`. Кадры BPF
в oops помечены как ненадёжные.

Остановить сенсор значит убрать один поток из очереди. Саму инструкцию
`mov r14, [rax+0xa0]` это не заменяет: тот же `NULL` из `pick_eevdf` уронит
любую другую задачу, которая в этот момент вызовет `schedule()`.

Коллектор `sched/debug` сам oops не печатает. Он читает seq_file раз в 1.5 с.
Строки, по которым поломка была бы видна (`vruntime`, `vlag`, `deadline`,
флаг eligible у задач внутри `cfs_rq`), в прошлых дампах консоли не попали:
печать обрывалась на `.exec_clock` первой `cfs_rq`. 24 октября `panic_print`
до `sched_debug` не дошёл.

## 7. Почему это не видно текущей ML-модели

Стадии по сисколлам, z-score и Isolation Forest смотрят на объём и форму
пользовательской активности. В окне сенсора этот момент — обычное ожидание
`futex`. Нагрузка, память, steal и диск в ту же минуту были в своей норме.

Сломанный инвариант живёт внутри runqueue:

- `cfs_rq.nr_running > 1`;
- `vruntime_eligible()` ложна для каждой сущности этого дерева, включая `curr`;
- `pick_eevdf` поэтому возвращает `NULL`, а `pick_next_task_fair` читает `my_q`.

На снимке `/sys/kernel/debug/sched/debug` это строки задач, у которых `vruntime`
далеко впереди `avg_vruntime` очереди, `vlag` вне слайса и нет ни одной eligible.
Снимок пишется раз в 1.5 с и только если процессор ещё исполняет коллектор.
Само чтение `NULL->my_q` происходит внутри `schedule()`, до следующей записи.

Правило, которое соответствует дампу: мутация планировщика, а не мутация
сисколловой цепочки. Поле, которое модель должна уметь показать, — «очередь fair
с задачами, ни одна из которых не eligible».

## 8. Что сделано с загрузчиком

24 октября около 13:54 UTC, после того как инстанс подняли вручную, следующая
загрузка переключена на `6.8.0-1066` → `6.8.0-1063-aws`, затем 1063 закреплён
как постоянный. Репозиторий приложения не менялся. Код сенсора не менялся.

На веб-хосте:

| Файл | Было | Стало |
|---|---|---|
| `/etc/default/grub` | `GRUB_DEFAULT=0` | `GRUB_DEFAULT=saved` |
| `/etc/default/grub.bak-20261024` | — | копия файла до правки, `GRUB_DEFAULT=0` |
| `/boot/grub/grubenv` | — | `saved_entry=Advanced options for Ubuntu>Ubuntu, with Linux 6.8.0-1063-aws` |

`grub.cfg` при `GRUB_DEFAULT=saved` берёт `next_entry`, иначе `saved_entry`.
Сначала `next_entry` указывал на 1063, а `saved_entry` оставляли на 1066, чтобы
неудачная загрузка 1063 откатилась сама. 1063 поднялся (`uname -r` =
`6.8.0-1063-aws`, uptime 0 мин, `/health` локально и `https://ring-0.sh/` отдали
200, юниты `kernel-ai`, `nginx`, `kernel-ai-netconsole` active). После этого
`saved_entry` переписан на 1063, `next_entry` пуст.

`6.8.0-1066-aws` остаётся в `/boot` и в меню Advanced options. Вернуться на него:

```bash
sudo grub-set-default "Advanced options for Ubuntu>Ubuntu, with Linux 6.8.0-1066-aws"
sudo reboot
```

Откат правки загрузчика к прежнему «всегда пункт 0» (а пункт 0 — это 1066, самое
новое ядро): вернуть `/etc/default/grub` из `.bak-20261024` и `update-grub`.

1063 выбран потому, что он уже стоит на диске и на нём этот инстанс прожил 27
суток без такого отказа. Это не патч `fair.c`. Функция `pick_next_task_fair` в
1063 тем же инвариантом не проверялась дизассемблером: сравнивался факт простоя,
не побайтовое равенство `reweight_entity`.

## 9. Повтор 25 октября, уже на 1063

26 октября 07:56 UTC сайт и SSH на `3.69.61.160` снова по таймауту. Текущий
`/var/log/kernel-ai-netconsole.log` пуст: logrotate сделал copytruncate в
00:00:15. Oops лежит в `/var/log/kernel-ai-netconsole.log.1`.

Вторая запись, seq 799, printk-uptime `114534.486` с. Загрузка 1063 была
24 октября в 13:54, это стена **2026-10-25 ~21:43 UTC**. Последняя реальная
точка Prometheus — около 21:41, хвост ряда до 21:46 это lookback в 5 минут,
не живой хост.

```text
BUG: kernel NULL pointer dereference, address: 00000000000000a0
Oops: 0000 [#1] SMP PTI
CPU: 0 PID: 595 Comm: kernel-ai-senso Not tainted 6.8.0-1063-aws #66~22.04.1-Ubuntu
RIP: 0010:pick_next_task_fair+0x91/0x460
RAX: 0000000000000000
CR2: 00000000000000a0
do_nanosleep
hrtimer_nanosleep
__x64_sys_nanosleep
ORIG_RAX: 0x23
Kernel panic - not syncing: Fatal exception
```

Байты вокруг `<4c> 8b b0 a0 00 00 00` те же, что 24 октября на 1066. Отличается
только immediate в `cmp [r13+0x2b0]` — это другой KASLR. Цепочка теперь
`do_nanosleep` → `schedule` → `pick_next_task_fair`, системный вызов 35, не
futex. PID сенсора 595, не 614. Дамп снова обрывается на списке задач
(`rcu_sched`, pid 16), `panic=-1` хост не поднял.

27 суток 1063 без этого oops были до возврата на 1066. Повторный простой на 1063
тем же `+0x91` эту развилку не закрывает.

## 10. Повтор 27 октября, снова 1063

27 октября 10:05 UTC сайт опять не отвечал, владелец перезагрузил инстанс.
К 10:09 UTC хост поднялся: `uname -r` = `6.8.0-1063-aws`, uptime 0 мин,
`http://127.0.0.1:8000/health` и `https://ring-0.sh/` отдали 200.

Oops в `/var/log/kernel-ai-netconsole.log` (13854 байт, mtime
`2026-10-27 05:18:22Z`). printk-uptime `76167.949` с ≈ 21 ч 9 мин, загрузка
этой сессии около **2026-10-26 08:09 UTC**, падение **2026-10-27 ~05:18 UTC**.
Prometheus `node_time_seconds` в окне 36 часов без дыр от `2026-10-26 08:07:35Z`
до хвоста `2026-10-27 05:23:05Z`; хвост после 05:18 — lookback, не живой хост.

```text
BUG: kernel NULL pointer dereference, address: 00000000000000a0
Oops: 0000 [#1] SMP PTI
CPU: 0 PID: 903 Comm: kernel-ai-senso Not tainted 6.8.0-1063-aws #66~22.04.1-Ubuntu
RIP: 0010:pick_next_task_fair+0x91/0x460
RAX: 0000000000000000
CR2: 00000000000000a0
schedule_hrtimeout_range
ep_poll
do_epoll_wait
do_compat_epoll_pwait
__x64_sys_epoll_pwait
ORIG_RAX: 0x119
Kernel panic - not syncing: Fatal exception
```

Байты вокруг `<4c> 8b b0 a0 00 00 00` совпадают с падением 25 октября на том же
1063, включая immediate `40 96 90 9c`. Цепочка на этот раз `epoll_pwait`
(системный вызов 281), не futex и не nanosleep. PID сенсора 903. Дамп снова
обрывается на печати задач, `panic=-1` машину не поднял.

Три пойманных oops — три разных сна (`futex`, `nanosleep`, `epoll_pwait`) и одна
инструкция. В jammy-updates новее `linux-aws-6.8 6.8.0-1066.69~22.04.1` нет
(опубликован 2026-09-30). `6.8.0-1067.70` лежит только в proposed. Оба ядра,
которые уже стояли на диске, эту развилку воспроизводят.

## 11. Повтор 27 октября днём, задача alloy

Та же загрузка `6.8.0-1063-aws` (старт около 10:09 UTC) умерла повторно.
Файл `/var/log/kernel-ai-netconsole.log` вырос до 27735 байт, mtime
`2026-10-27 13:47:11Z`. printk-uptime второго oops `13105.719` с ≈ 3 ч 38 мин,
стена **2026-10-27 ~13:47 UTC**. В 17:21 UTC SSH и `https://ring-0.sh/` всё ещё
по таймауту.

```text
BUG: kernel NULL pointer dereference, address: 00000000000000a0
CPU: 0 PID: 549 Comm: alloy Not tainted 6.8.0-1063-aws #66~22.04.1-Ubuntu
RIP: 0010:pick_next_task_fair+0x91/0x460
__x64_sys_nanosleep
ORIG_RAX: 0x23
Kernel panic - not syncing: Fatal exception
```

На процессоре в этот раз Grafana Alloy, PID 549, сон в `nanosleep`. Сенсора в
заголовке нет. Инструкция та же.

## 12. Alarm и пятый oops, 28 октября

После включения перезагрузки по instance status check журнал веб-хоста
показывает две загрузки:

| Загрузка | Старт | Конец | Что это |
|---|---|---|---|
| `-1` `44ecd886…` | 2026-10-27 17:30:25 | 2026-10-28 00:02:28 | подъём инстанса, лежавшего с 13:46. Журнал обрывается на успешном `kernel-ai-systemd-metrics`, без `reboot.target` |
| `0` `2caa3e1b…` | 2026-10-28 00:16:25 | ещё работает на 2026-10-29 07:41 (1 день 7 ч) | внешний рестарт через 14 минут после паники. `EXT4-fs (xvda1): recovery required`, удалены 2 orphan inode |

Пятый oops, `/var/log/kernel-ai-netconsole.log.1`, printk-uptime `23556.615` с.
От старта 17:30:25 это **2026-10-28 00:03 UTC**, журнал дожил до 00:02:28.

```text
BUG: kernel NULL pointer dereference, address: 00000000000000a0
CPU: 0 PID: 465 Comm: python3 Not tainted 6.8.0-1063-aws #66~22.04.1-Ubuntu
RIP: 0010:pick_next_task_fair+0x91/0x460
do_select
core_sys_select
do_pselect
__x64_sys_pselect6
ORIG_RAX: 0x10e
Kernel panic - not syncing: Fatal exception
```

Системный вызов 270, `pselect6`. Пять пойманных паник и пять разных снов:
`futex`, `nanosleep`, `epoll_pwait`, ещё раз `nanosleep` у alloy, `pselect6`
у `python3`. Текущий `/var/log/kernel-ai-netconsole.log` после ротации
2026-10-29 00:00 пуст: с 00:16 28 октября нового oops нет.

Патч на эту развилку: `kernel-patches/0001-sched-eevdf-fall-back-when-nobody-is-eligible.patch`
(текущие деревья, функция `__pick_eevdf`) и
`kernel-patches/0001-sched-eevdf-fall-back-when-nobody-is-eligible-6.8.patch`
(`pick_eevdf` в 6.8.12, база `6.8.0-1063.66` / `6.8.0-1066.69`). Если подходящей
сущности нет, возвращается самая левая в дереве, а не NULL. `Signed-off-by`
пустой.
