#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Потоковый просмотр торрента: libtorrent качает файл по порядку и сразу отдаёт его по HTTP с Range.
Общий код сервера NL (chima_stream.py) и зеркал в РФ (mirror/chima_mirror.py).
Файлы удаляются, если торрент не смотрели STREAM_TTL (сутки), или раньше — когда на диске мало места.
"""
import json
import logging
import os
import re
import shutil
import threading
import time

import libtorrent as lt

STREAM_TTL = 24 * 3600
STALL = 180  # сек без нужного куска — обрываем ответ
WINDOW_BYTES = 32 * 1024 * 1024
VIDEO = re.compile(r"(?i)\.(mkv|mp4|m4v|avi|mov|ts|m2ts|wmv|mpg|mpeg|webm)$")
TRACKERS = [
    "http://bt.t-ru.org/ann?magnet", "http://bt2.t-ru.org/ann?magnet",
    "udp://tracker.opentrackr.org:1337/announce", "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce", "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
]

log = logging.getLogger("chima-stream")


class Item:
    def __init__(self, tid, handle, path):
        self.id = tid
        self.h = handle
        self.path = path
        self.files = set()       # файлы, которые смотрят (остальные не качаются)
        self.uids = set()        # кто открывал (для списка загрузок в боте)
        self.init = False        # приоритеты выставлены после получения метаданных
        self.last = time.time()  # последнее обращение
        self.error = ""


class Engine:
    def __init__(self, root, port, min_free, dump_path=None, upload=2 * 1024 * 1024):
        self.root, self.min_free, self.dump_path = root, min_free, dump_path
        os.makedirs(root, exist_ok=True)
        self.ses = lt.session({
            "listen_interfaces": "0.0.0.0:%d,[::]:%d" % (port, port),
            "upload_rate_limit": upload,
            "connections_limit": 400,
            "alert_mask": lt.alert.category_t.storage_notification,
            "enable_dht": True,
            "active_downloads": 8,
            "active_limit": 16,
        })
        self.items = {}
        self.lock = threading.RLock()
        self.reads = {}                  # (торрент, кусок) → ожидающие чтения
        self.reads_lock = threading.Lock()
        threading.Thread(target=self.alerts, daemon=True).start()
        # Буфер от прошлого запуска: торренты без состояния не восстанавливаем — чистим
        for name in os.listdir(root):
            shutil.rmtree(os.path.join(root, name), ignore_errors=True)
        threading.Thread(target=self.loop, daemon=True).start()

    # ── чтение куска ──
    # Читать файл с диска нельзя: кусок уже «скачан», а часть блоков ещё не записана — плеер получал нули
    # («No valid varint length mask»). read_piece отдаёт данные через сам libtorrent, вместе с незаписанным.
    def alerts(self):
        while True:
            try:
                self.ses.wait_for_alert(500)
                for a in self.ses.pop_alerts():
                    if isinstance(a, lt.read_piece_alert):
                        key = (str(a.handle.info_hash()), a.piece)
                        data = None if a.error.value() else bytes(a.buffer)
                        with self.reads_lock:
                            waiter = self.reads.pop(key, None)
                        if waiter:
                            waiter["data"] = data
                            waiter["done"].set()
            except Exception as e:
                log.warning("alerts: %s", e)
                time.sleep(1)

    def piece(self, it, piece, timeout=30):
        """Содержимое скачанного куска или None."""
        key = (str(it.h.info_hash()), piece)
        with self.reads_lock:
            waiter = self.reads.get(key)
            if waiter is None:
                waiter = self.reads[key] = {"done": threading.Event(), "data": None}
                it.h.read_piece(piece)
        if not waiter["done"].wait(timeout):
            with self.reads_lock:
                self.reads.pop(key, None)
        return waiter["data"]

    # ── добавление ──
    def open(self, tid, magnet=None, torrent=None):
        tid = tid.lower()
        if not re.fullmatch(r"[0-9a-z]{32,64}", tid):
            raise ValueError("bad id")
        with self.lock:
            it = self.items.get(tid)
            if it:
                it.last = time.time()
                return it
            self.free_space()
            path = os.path.join(self.root, tid)
            os.makedirs(path, exist_ok=True)
            if torrent:
                atp = lt.add_torrent_params()
                atp.ti = lt.torrent_info(lt.bdecode(torrent))
            elif magnet:
                atp = lt.parse_magnet_uri(magnet)
            else:
                raise ValueError("нужна magnet-ссылка или торрент-файл")
            atp.save_path = path
            atp.trackers = list(atp.trackers) + [t for t in TRACKERS if t not in atp.trackers]
            atp.flags |= lt.torrent_flags.sequential_download
            atp.flags &= ~lt.torrent_flags.auto_managed
            atp.flags &= ~lt.torrent_flags.paused
            h = self.ses.add_torrent(atp)
            it = Item(tid, h, path)
            self.items[tid] = it
            log.info("добавлен %s", tid)
            return it

    def get(self, tid):
        with self.lock:
            it = self.items.get(tid.lower())
            if it:
                it.last = time.time()
            return it

    def remove(self, it):
        with self.lock:
            self.items.pop(it.id, None)
        try:
            self.ses.remove_torrent(it.h, lt.session.delete_files)
        except Exception as e:
            log.warning("remove %s: %s", it.id, e)
        time.sleep(1)
        shutil.rmtree(it.path, ignore_errors=True)
        log.info("удалён %s", it.id)

    def free_space(self):
        """Освобождает место, удаляя самые давно не смотренные торренты."""
        while shutil.disk_usage(self.root).free < self.min_free():
            with self.lock:
                old = sorted(self.items.values(), key=lambda x: x.last)
            if not old:
                return
            self.remove(old[0])

    def snapshot(self):
        """Идущие временные просмотры (для списка загрузок в боте)."""
        with self.lock:
            items = list(self.items.values())
        out = []
        for it in items:
            try:
                st = it.h.status()
                out.append({"id": it.id, "name": st.name or it.id[:12], "uids": sorted(it.uids),
                            "size": st.total_wanted, "done": st.total_wanted_done,
                            "rate": st.download_payload_rate, "last": int(it.last)})
            except Exception as e:
                log.warning("dump %s: %s", it.id, e)
        return out

    def dump(self):
        """Временные просмотры — в файл: его читает бот («Загрузки на сервер»)."""
        out, path = self.snapshot(), self.dump_path
        try:
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump({"ts": int(time.time()), "items": out}, f, ensure_ascii=False)
            os.replace(path + ".tmp", path)
        except OSError as e:
            log.warning("stream_now: %s", e)

    # ── фоновый цикл: приоритеты после метаданных, удаление старого ──
    def loop(self):
        tick = 0
        while True:
            time.sleep(1)
            tick += 1
            if self.dump_path and tick % 5 == 0:
                self.dump()
            with self.lock:
                items = list(self.items.values())
            for it in items:
                try:
                    if not it.init:
                        ti = it.h.torrent_file()
                        if ti is not None:
                            n = ti.files().num_files()
                            it.h.prioritize_files([7 if i in it.files else 0 for i in range(n)])
                            it.init = True
                    if time.time() - it.last > STREAM_TTL:
                        self.remove(it)
                except Exception as e:
                    log.warning("loop %s: %s", it.id, e)

    def status(self, it):
        st = it.h.status()
        ti = it.h.torrent_file()
        files = []
        if ti is not None:
            fs = ti.files()
            for i in range(fs.num_files()):
                files.append({"index": i, "path": fs.file_path(i), "size": fs.file_size(i),
                              "video": bool(VIDEO.search(fs.file_name(i)))})
        return {
            "id": it.id,
            "ready": ti is not None,
            "name": st.name,
            "files": files,
            "rate": st.download_payload_rate,
            "peers": st.num_peers,
            "known": st.list_peers,
            "progress": st.progress,
            "have": st.total_done,
            "dht": self.ses.status().dht_nodes if hasattr(self.ses.status(), "dht_nodes") else 0,
            "error": it.error or (st.errc.message() if st.errc.value() else ""),
        }

    def select(self, it, index):
        """Смотрим файл index: он качается первым, остальные — нет."""
        with self.lock:
            if index in it.files and it.init:
                return
            it.files.add(index)
            ti = it.h.torrent_file()
            if ti is not None:
                n = ti.files().num_files()
                it.h.prioritize_files([7 if i in it.files else 0 for i in range(n)])
                it.init = True


def serve(self, engine, it, ti, index, head):
    """Отдать файл index торрента по HTTP (Range), докачивая нужные куски. self — обработчик запроса."""
    fs = ti.files()
    size = fs.file_size(index)
    start, end, partial = 0, size - 1, False
    rng = self.headers.get("Range")
    if rng:
        m = re.match(r"bytes=(\d*)-(\d*)", rng)
        if m:
            a, b = m.groups()
            if not a and b:
                start = max(0, size - int(b))
            else:
                start = int(a or 0)
                if b:
                    end = min(int(b), size - 1)
            partial = True
    if start >= size:
        self.send_response(416)
        self.send_header("Content-Range", "bytes */%d" % size)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return
    length = end - start + 1
    self.send_response(206 if partial else 200)
    self.send_header("Content-Type", "video/x-matroska" if fs.file_name(index).lower().endswith(".mkv")
                     else "video/mp4" if fs.file_name(index).lower().endswith((".mp4", ".m4v"))
                     else "application/octet-stream")
    self.send_header("Accept-Ranges", "bytes")
    self.send_header("Content-Length", str(length))
    if partial:
        self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
    self.end_headers()
    if head:
        return
    engine.select(it, index)
    h = it.h
    plen = ti.piece_length()
    last_piece = ti.num_pieces() - 1
    window = max(4, WINDOW_BYTES // plen)
    try:
        h.clear_piece_deadlines()
    except Exception:
        pass
    # Индекс контейнера (Cues у MKV, moov у MP4) часто лежит в КОНЦЕ файла, а качаем мы с начала.
    # Плеер сразу прыгает за индексом в конец — если его там ещё нет, фильм не открывается
    # (ERROR_PARSING_CONTAINER / «No valid varint length mask»). Поэтому заранее с высоким
    # приоритетом подтягиваем последние и первые куски именно этого файла.
    try:
        first_fp = ti.map_file(index, 0, 1).piece
        last_fp = ti.map_file(index, max(0, size - 1), 1).piece
        for k in range(8):
            p = last_fp - k
            if first_fp < p <= last_piece and not h.have_piece(p):
                h.set_piece_deadline(p, 1500 + k * 300)
        for k in range(min(window, last_fp - first_fp + 1)):
            p = first_fp + k
            if not h.have_piece(p):
                h.set_piece_deadline(p, 300 + k * 200)
    except Exception:
        pass
    pos, stop = start, start + length
    try:
        while pos < stop:
            it.last = time.time()
            chunk = min(256 * 1024, stop - pos)
            pr = ti.map_file(index, pos, chunk)
            piece = pr.piece
            if not h.have_piece(piece):
                for k in range(window):
                    p = piece + k
                    if p > last_piece:
                        break
                    if not h.have_piece(p):
                        h.set_piece_deadline(p, 300 + k * 200)
                t0 = time.time()
                while not h.have_piece(piece):
                    if it.id not in engine.items or time.time() - t0 > STALL:
                        return
                    time.sleep(0.1)
            data = engine.piece(it, piece)
            if not data:
                return
            data = data[pr.start:pr.start + min(stop - pos, len(data) - pr.start)]     # весь остаток куска разом
            self.wfile.write(data)
            pos += len(data)
    except (BrokenPipeError, ConnectionResetError):
        pass  # плеер закрыл соединение (перемотка)
    finally:
        if pos < stop:      # отдали не всё — соединение повторно использовать нельзя
            self.close_connection = True
