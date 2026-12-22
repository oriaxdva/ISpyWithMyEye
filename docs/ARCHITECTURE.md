# Архитектура ISpyWithMyEye v9.5

## Слои

```
┌─────────────────────┐
│  scan_local.py      │  ввод цели: парсинг, валидация, диспетчеризация
│  (v2.2)             │  знает только: парсер + safety_gate + ISpy
└─────────┬───────────┘
          │ ScanTarget / строка цели
┌─────────▼───────────┐
│  ISpyWithMyEye.py   │  сканирование (плагин-сканер) → улики →
│  (v9.5)             │  вердикт (плагин-движок) → отчёты (опционально)
└─────────────────────┘
          ▲
┌─────────┴───────────┐
│  safety_gate.py     │  граница легальности: только частные сети, ≤ /16
│  (v1.0)             │  ноль импортов из проекта, ноль print
└─────────────────────┘
```

## Контракты

### Сканер

```python
class ScannerBackend:
    def scan(self, target) -> list[dict]   # сырые улики, без вердиктов
```

Ключи словаря-улики: `ip`, `mac`, `alive`, `open_ports`, `rtsp`, `rtsp_banner`,
`http_banners`, `http_bodies`, `video_paths`, `auth_blocked`, `rev_dns`.

### Вердикт

```python
class VerdictBackend:
    def analyze(self, devices) -> list[dict]   # score, reasons, verdict_*
```

### Гейт

```python
SafetyGate.check_hosts(list)  -> (ok, reason)
SafetyGate.check_cidr(str)    -> (ok, reason | net)   # размер проверяется до разворота
SafetyGate.check_range(str)   -> (ok, reason | hosts) # то же
SafetyGate.check_count(int)   -> (ok, reason)
SafetyGate.is_private(str)    -> bool
```

## Защита в глубину

1. Гейт в `scan_local` — отсекает неверный ввод на входе.
2. Гейт в ISpy (`run_from_target` + внутри сканера) — финальная инстанция при любом
   способе вызова.
3. Гейты изолированы друг от друга: подмена одного не отключает второй.

## Точки расширения

- свой сканер: наследуй `ScannerBackend`, зарегистрируй `@register_scanner("имя")`;
- свой вердикт: наследуй `VerdictBackend`, зарегистрируй `@register_verdict("имя")`;
- порты и пути: аргументы конструктора сканера, без правки логики.

## Что осознанно НЕ входит

- перебор паролей и любые попытки аутентификации;
- эксплойты, SNMP-walk, ONVIF-команды записи;
- сканирование нечастных сетей (гейт — часть замысла, не отключается флагами);
- обход гейта через вопрос y/n — удалённый модуль означает честный отказ (exit 2).
