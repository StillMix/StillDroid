# A32: результаты этапа 1

**Статус: BLOCKED_NOT_BUILDABLE_NOT_FLASHABLE.**

Заводская база: A325FXXSCDYB2 SER. Пакет OS13 содержит vendor SDK/VNDK31, manifest FCM5, policy31.0; shipping API30. Из заводского boot извлечён действительный IKCONFIG ядра `4.14.186-27270957`. Донорский исходник объявляет `4.14.357`; готовый kernel artifact и финальный `.config` донора отсутствуют.

## Реальные проверки

| Проверка | Результат | Ограничение |
| --- | --- | --- |
| `checkvintf --check-one` vendor/odm | exit0 | Проверка разбора XML, не запуска HAL |
| AOSP framework metadata + stock vendor/odm + stock kernel/IKCONFIG | exit65 | Диагностика, не сертификация продукта A32 |
| Объявленная версия ядра донора + исходный defconfig | exit70 | Defconfig не заменяет окончательную конфигурацию ядра |
| `avbtool info_image` stock vbmeta/vbmeta_system | exit0 | Разбор заголовков, не подтверждение доверия загрузчика |

Точная основная ошибка:

```text
Runtime info and framework compatibility matrix are incompatible:
No kernel entry found for kernel version 4.14 at kernel FCM version 5.
```

Также обнаружены экземпляры HAL, не указанные в использованной framework matrix. Текущие матрицы начинаются с FCM7; для него подключены требования 5.10/5.15. Уровень stock manifest не менялся, параметр `--kernel` передавался явно.

Для этой диагностики прочитаны уже существующие framework XML из Cuttlefish output. Его образы не используются для телефона. Для полной проверки нужны реальные A32 system/system_ext/product/APEX VINTF-артефакты и полный набор требований устройства.

Полные команды, stdout/stderr и exit codes: [reports](../devices/a32/reports/). Пути в опубликованных логах обезличены. [Все блокеры](../devices/a32/BLOCKERS.json).

## AVB и шифрование

- Stock vbmeta/vbmeta_system: `SHA256_RSA4096`, `Flags: 0`, `Rollback Index: 0`. Доверие загрузчика SM-A325F к собственной подписанной цепочке и его KG/RMM/FRP/OEM-unlock состояние не проверены. Полная криптографическая цепочка всех разделов не проверена.
- Штатные fstab vendor/ramdisk включают FBE `aes-256-xts:aes-256-cts:v2`, `inlinecrypt` и каталог ключей `/metadata/vold/metadata_encryption`. Это подтверждает конфигурацию stock, но не работоспособность vold/keymaster/gatekeeper под AOSP17.
- Донорские `--flags 3`, отключение kernel requirements, нешифрованная запись `/data`, ELF bypasses и обход проверки RefBase не перенесены.

Ни один аппаратный HAL не подключён к шаблонам. Закрытые файлы, boot/vbmeta images и извлечённый stock IKCONFIG не распространяются этим репозиторием.

## Повторить локальный сбор свидетельств

При уже имеющихся host tools AOSP и локальном заводском пакете:

```sh
python3 tools/collect_factory_metadata.py \
  --aosp-root "$AOSP_ROOT" \
  --factory-dir "$FACTORY_DIR" \
  --work-dir .local/a32
```

Инструмент читает заводские файлы и существующие AOSP XML, пишет только в `--work-dir`, не монтирует разделы и не обращается к телефону. Он не запускает сборку, repo sync, скрипты LibrA или прошивку. Если встроенного kernel config нет, проверка не продолжается с отключёнными требованиями ядра.

На зафиксированном исходном наборе ожидается exit65, а не успех. Не использовать этот результат как разрешение прошивки.
