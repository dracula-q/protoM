#!/usr/bin/env python3
"""Interactive Linux server installation and in-place upgrade for protoM."""
import fcntl
import filecmp
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import urlopen

REPO = "https://github.com/dracula-q/protoM"
API = "https://api.github.com/repos/dracula-q/protoM/releases"
PROGRAM = "protom-server"


def prompt(label, default=""):
    return input(f"{label} [{default}]: ").strip() or default


def port(label, default, minimum=1):
    while True:
        value = prompt(label, str(default))
        if value.isascii() and value.isdecimal() and minimum <= int(value) <= 65535:
            return int(value)
        print(f"Введите число от {minimum} до 65535.")


def download(url, path):
    with urlopen(url, timeout=60) as response, path.open("xb") as out:
        shutil.copyfileobj(response, out)


def github_archive(stage, arch, tag):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag):
        raise ValueError("Укажите тег релиза или существующий путь к архиву.")
    endpoint = "latest" if tag == "latest" else "tags/" + quote(tag, safe="")
    try:
        with urlopen(f"{API}/{endpoint}", timeout=30) as response:
            release = json.load(response)
    except HTTPError as err:
        if err.code == 404:
            raise ValueError("Релиз недоступен. Для приватного релиза скачайте комплект VPS через gh.") from err
        raise
    names = [a["name"] for a in release["assets"] if archive_matches(a["name"], arch)]
    if not names:
        raise ValueError(f"В релизе нет архива сервера для linux/{arch}.")
    for i, name in enumerate(names, 1):
        print(f"{i}. {name}")
    selected = prompt("Номер архива", "1")
    if not selected.isdecimal() or not 1 <= int(selected) <= len(names):
        raise ValueError("Нет такого номера архива.")
    archive = stage / names[int(selected) - 1]
    base = REPO + "/releases/download/" + quote(release["tag_name"], safe="")
    download(base + "/SHA256SUMS", stage / "SHA256SUMS")
    download(base + "/" + quote(archive.name), archive)
    return archive


def fetch_release(stage, arch):
    nearby = Path(__file__).resolve().parent
    current = nearby / f"protom-server-linux-{arch}.tar.gz"
    if not current.is_file():
        current = current.with_suffix("")  # Older bundles used uncompressed tar.
    bundled = [current] if current.is_file() else list(nearby.glob(f"protom-server-*-linux-{arch}.tar.gz"))
    default = str(bundled[0]) if len(bundled) == 1 and (nearby / "SHA256SUMS").is_file() else "latest"
    choice = prompt("Тег релиза на GitHub или путь к локальному архиву сервера", default)
    local = Path(choice).expanduser()
    if local.is_file():
        archive = stage / local.name
        shutil.copyfile(local, archive)
        manifest = local.with_name("SHA256SUMS").read_text()
    else:
        archive = github_archive(stage, arch, choice)
        manifest = (stage / "SHA256SUMS").read_text()

    if not archive_matches(archive.name, arch):
        raise ValueError(f"Ожидался архив protom-server-linux-{arch}.tar.gz или архив этой архитектуры из старого релиза.")
    hashes = [m[1] for line in manifest.splitlines()
              if (m := re.fullmatch(r"([a-fA-F0-9]{64}) [ *](.+)", line)) and m[2] == archive.name]
    with archive.open("rb") as src:
        digest = hashlib.sha256()
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    if len(hashes) != 1 or hashes[0].lower() != digest.hexdigest():
        raise ValueError(f"Проверка SHA256SUMS для {archive.name} не прошла.")

    folder = archive.stem if archive.suffix == ".tar" else archive.name[:-len(".tar.gz")]
    member = folder + "/" + PROGRAM
    binary = stage / PROGRAM
    with tarfile.open(archive, "r:*") as tar:
        files = [m for m in tar if m.name == member]
        if len(files) != 1 or not files[0].isfile():
            raise ValueError("В архиве отсутствует ожидаемый исполняемый файл.")
        with binary.open("xb") as out, tar.extractfile(files[0]) as src:
            shutil.copyfileobj(src, out)
    binary.chmod(0o755)
    subprocess.run([binary, "-version"], check=True)
    return archive, digest.hexdigest()


def archive_matches(name, arch):
    if name in (f"protom-server-linux-{arch}.tar.gz", f"protom-server-linux-{arch}.tar"):
        return True
    # Releases before the shorter names included the version and used gzip.
    return re.fullmatch(r"protom-server-[A-Za-z0-9._-]+-linux-" + arch + r"\.tar\.gz", name) is not None


def upgrade_config(cfg, stage):
    # Both programs resolve relative key files beside the original config.
    config = json.loads(cfg.read_text())
    host = "127.0.0.1:443" if config["listen"].rsplit(":", 1)[-1] == "0" else "127.0.0.1"
    args = ["-config", cfg, "-link", host]
    links = subprocess.check_output([stage / PROGRAM, *args], text=True)
    old = cfg.parent / PROGRAM
    if config.get("opening_shield") is not None or not old.is_file() or not links.strip():
        return None
    old_links = subprocess.check_output([old, *args], text=True)

    def shield_enabled(output):
        first = urlsplit(output.splitlines()[0])
        return parse_qs(first.query).get("shield") != ["off"]

    previous = shield_enabled(old_links)
    if previous != shield_enabled(links):
        config["opening_shield"] = previous
        return config
    return None


def save_upgrade_config(cfg, config):
    target = cfg.resolve(strict=True)
    original = target.stat()
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as pending:
        tmp = Path(pending.name)
    try:
        write_json(tmp, config)
        os.chown(tmp, original.st_uid, original.st_gid)
        shutil.copymode(target, tmp)
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def new_accounts(first):
    accounts = []
    while True:
        name = prompt("Имя клиента" if not accounts else "Имя следующего клиента (Enter — закончить)",
                      "default" if not accounts else "")
        if not name:
            break
        if not name.isprintable() or any(u["name"] == name for u in accounts):
            print("Введите уникальное имя без управляющих символов.")
            continue
        entry = first.copy() if not accounts else {"id": os.urandom(8).hex(), "psk": os.urandom(32).hex()}
        entry["name"] = name
        while True:
            password = getpass.getpass("Пароль (Enter — сгенерировать случайный ключ): ")
            if not password:
                break
            if getpass.getpass("Повторите пароль: ") == password:
                entry["psk"] = hashlib.scrypt(password.encode(), salt=bytes.fromhex(entry["id"]),
                                              n=32768, r=8, p=1, maxmem=64 << 20, dklen=32).hex()
                break
            print("Пароли различаются.")
        accounts.append(entry)
    return accounts


def public_host():
    while True:
        value = input("Публичный IP или DNS-имя VPS для клиентских конфигов: ").strip()
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            try:
                domain = value.rstrip(".").encode("idna").decode("ascii")
            except UnicodeError:
                domain = ""
            label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            if len(domain) <= 253 and all(re.fullmatch(label, part) for part in domain.split(".")):
                return domain
        print("Введите IP или DNS-имя без порта и схемы.")


def configure(stage):
    cfg = stage / "server.json"
    subprocess.run([stage / PROGRAM, "-config", cfg, "-init"], check=True, stdout=subprocess.DEVNULL)
    config = json.loads(cfg.read_text())
    tcp = port("Порт TCP", 443)
    udp = port("Порт UDP (0 — выключить)", 8443, minimum=0)
    host = public_host()
    bind = "0.0.0.0"
    try:
        if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
            bind = "[::]"
    except ValueError:
        pass
    config["listen"] = f"{bind}:{tcp}"
    if udp:
        config["udp_listen"] = f"{bind}:{udp}"
    else:
        config.pop("udp_listen", None)
    write_json(cfg, config)
    accounts = new_accounts(json.loads((stage / "users.json").read_text())[0])
    write_json(stage / "users.json", accounts)
    output = subprocess.check_output([stage / PROGRAM, "-config", cfg, "-link", host], text=True)
    links = output.splitlines()
    if len(links) != len(accounts):
        raise ValueError("Количество ссылок не совпадает с количеством клиентов.")
    clients = stage / "clients"
    clients.mkdir()
    for index, (user, link) in enumerate(zip(accounts, links), 1):
        name = f"client-{index}.json"
        write_json(clients / name, {"socks5": "127.0.0.1:1080", "links": [link]})
        print(f"{user['name']} → ~/protoM/clients/{name}")
    return ["dialect.secret", "users.json", "server.json", "clients"]


def install(dest, stage, arch):
    cfg = dest / "server.json"
    binary = dest / PROGRAM
    upgrade = cfg.is_file()
    if not upgrade and any(os.path.lexists(dest / name) for name in
                           [PROGRAM, "server.json", "users.json", "dialect.secret", "clients", "replay.cache"]):
        raise ValueError("Неполная установка. Проверьте расположение server.json и восстановите комплект из копии.")
    print("Обновление программы с сохранением настроек и ключей." if upgrade else "Новая установка.")
    archive, digest = fetch_release(stage, arch)
    updated_config = None
    if upgrade:
        updated_config = upgrade_config(cfg, stage)
        new_files = []
    else:
        new_files = configure(stage)

    downloads = dest / "downloads" / digest
    downloads.mkdir(parents=True, exist_ok=True)
    archive.replace(downloads / archive.name)
    (stage / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
    (stage / "SHA256SUMS").replace(downloads / "SHA256SUMS")
    print(f"Проверенный архив: {downloads / archive.name}")
    changed = not binary.exists() or not filecmp.cmp(binary, stage / PROGRAM, shallow=False)
    if binary.exists() and changed:
        shutil.copy2(binary, stage / "previous")
        (stage / "previous").replace(dest / "protom-server.previous")
    published = []
    try:
        if updated_config is not None:
            # The explicit setting works with both binaries, including after rollback.
            save_upgrade_config(cfg, updated_config)
            print("В server.json сохранён прежний режим opening_shield для действующих ссылок.")
        for name in new_files:
            target = dest / name
            if os.path.lexists(target):
                raise FileExistsError(str(target))
            (stage / name).rename(target)
            published.append(target)
        if changed:
            (stage / PROGRAM).replace(binary)
    except BaseException:
        for path in reversed(published):
            if path.is_dir():
                path.rename(stage / path.name)
            else:
                path.unlink()
        raise
    installer = dest / "install.py"
    if not installer.exists() or not filecmp.cmp(__file__, installer, shallow=False):
        shutil.copyfile(__file__, stage / "install.py")
        (stage / "install.py").chmod(0o700)
        (stage / "install.py").replace(installer)
    print(f"Установлено в {dest}. Запуск вручную: cd ~/protoM && ./protom-server")
    configure_service(dest)


def configure_service(dest):
    binary = dest / PROGRAM
    cfg = dest / "server.json"
    service = "protom-server.service"
    manual = f"cd ~/protoM && ./{PROGRAM} -config server.json -service"
    if not (Path("/run/systemd/system").is_dir() and shutil.which("systemctl") and os.geteuid() == 0):
        print(f"Для настройки службы используйте {manual} (см. README).")
        return

    def property_value(key):
        result = subprocess.run(["systemctl", "show", "-p", key, "--value", service],
                                stdout=subprocess.PIPE, text=True)
        value = result.stdout.strip()
        if not (key == "LoadState" and value == "not-found"):
            result.check_returncode()
        return value

    loaded = property_value("LoadState")
    if loaded == "not-found":
        question = "Установить службу systemd и запустить сервер? [д/Н]: "
        action = "install"
    elif loaded == "loaded":
        start = property_value("ExecStart")
        # An existing unit might point to another install on the same VPS.
        explicit_config = f"argv[]={binary} -config {cfg} ;" in start
        default_config = f"argv[]={binary} ;" in start and property_value("WorkingDirectory") == str(dest)
        if f"path={binary} ;" not in start or not (explicit_config or default_config):
            print("У существующей службы другой путь запуска. Проверьте systemctl cat protom-server.")
            return
        question = "Перезапустить службу сейчас? Активные соединения закроются. [д/Н]: "
        action = "restart"
    else:
        print(f"Состояние службы {loaded}. Проверьте systemctl status protom-server.")
        return
    if input(question).strip().casefold() not in ("д", "да", "y", "yes"):
        return
    if action == "install":
        unit = subprocess.check_output([binary, "-config", cfg, "-service"])
        target = Path("/etc/systemd/system") / service
        with target.open("xb") as output:
            output.write(unit)
        target.chmod(0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", service], check=True)
    else:
        subprocess.run(["systemctl", "restart", service], check=True)
    subprocess.run(["systemctl", "is-active", "--quiet", service], check=True)
    print("Служба protom-server запущена.")


def main():
    if sys.platform != "linux":
        raise ValueError("Серверный установщик предназначен для Linux.")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch:
        raise ValueError("Поддерживаются Linux amd64 и arm64.")
    os.umask(0o077)
    dest = Path.home() / "protoM"
    dest.mkdir(mode=0o700, exist_ok=True)
    with (dest / ".install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(dir=dest, prefix=".install-") as stage:
            install(dest, Path(stage), arch)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError, URLError, EOFError) as err:
        sys.exit(f"Ошибка установки: {err}")
    except KeyboardInterrupt:
        sys.exit("Установка прервана.")
