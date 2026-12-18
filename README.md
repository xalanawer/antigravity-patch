# Antipatch

**Простая утилита для восстановления доступа к Google Antigravity через VPN или прокси.**

## Зачем нужен Antipatch?

Antigravity использует `language_server.exe` для взаимодействия с серверами Google. Из-за особенностей его сетевой логики обычного VPN или прокси может быть недостаточно для работы Antigravity.

Antipatch модифицирует `language_server.exe`, изменяя его сетевую логику.

Утилита не заменяет VPN или прокси, а дополняет их.

## Системные требования

- Windows 10 / 11
- Установленный Antigravity
- Go 1.22 или новее
- Работающий VPN или прокси

## Установка и использование

### 1. Скачивание

Скачайте исходный код репозитория и распакуйте его в удобную папку.

### 2. Сборка

Откройте PowerShell в папке проекта и выполните:

```powershell
go build -o antipatch.exe ./cmd/antipatch
```

После сборки в папке проекта появится `antipatch.exe`.

### 3. Применение патча

Полностью закройте Antigravity и выполните:

```powershell
.\antipatch.exe patch "$env:LOCALAPPDATA\Programs\antigravity\resources\bin\language_server.exe"
```

### 4. Запуск Antigravity

Включите VPN или прокси и запустите Antigravity.

## Как удалить патч?

Закройте Antigravity и выполните следующую команду для восстановления оригинального `language_server.exe`:

```powershell
.\antipatch.exe restore "$env:LOCALAPPDATA\Programs\antigravity\resources\bin\language_server.exe"
```

## Примечания

- После обновления Antigravity может потребоваться повторное применение патча.
- Команды рассчитаны на стандартный путь установки Antigravity.

---

Antipatch — независимый проект, не связанный с Google.

Если Antipatch оказался для вас полезным, вы можете поддержать его развитие. Это необязательный способ сказать спасибо автору.

[Поддержать проект](https://pay.cloudtips.ru/p/af74010c)

<img width="260" alt="QR-код для добровольной поддержки проекта" src="https://github.com/user-attachments/assets/3ff64160-856d-44fb-89c6-1d720cd8d4dc" />