"""Чтение только завершённых строк с контрольной точкой после экспорта."""

import os
import time
from contextlib import closing
from hashlib import sha256
from uuid import uuid4

from .pipeline import connect
from .reporting import export
from .settings import local
from .store import IncidentRepository


def anchor(f, pos):
    """Проверяет непрерывность файла возле смещения.

    Args:
        f: Открытый журнал.
        pos: Смещение чтения.

    Returns:
        Отпечаток конца прочитанного участка.
    """
    f.seek(max(0, pos - 256))
    return sha256(f.read(min(pos, 256))).hexdigest()


def snapshot(result, c):
    """Изолирует снимки при вызове мониторинга без менеджера сеанса."""
    path = local(c.output) / "snapshots" / result["run"]
    path.mkdir(parents=True)
    export(result, c.model_copy(update={"output": str(path)}))


def tick(app, writer=snapshot, *, interval=None):
    """Обрабатывает полные строки и сдвигает позицию после успешной записи.

    Args:
        app: Конвейер анализа.
        writer: Функция сохранения снимка.
        interval: Обработчик границ пакета.

    Returns:
        Результат пакета или отсутствие новых строк.
    """
    c = app.c
    path = local(c.log)
    key = c.sensor + ":" + str(path.absolute())
    with closing(connect(c)) as db:
        IncidentRepository(db, c)
        state = db.execute(
            "SELECT identity,offset,anchor,generation FROM checkpoints WHERE path=?",
            (key,),
        ).fetchone()
        with path.open("rb") as f:
            info = os.fstat(f.fileno())
            identity = f"{info.st_dev}:{info.st_ino}"
            pos = 0
            generation = uuid4().hex
            if (
                state
                and state[0] == identity
                and info.st_size >= state[1]
                and anchor(f, state[1]) == state[2]
            ):
                pos = state[1]
                generation = state[3]
            else:
                with db:
                    db.execute(
                        "INSERT OR REPLACE INTO checkpoints VALUES(?,?,?,?,?)",
                        (key, identity, 0, anchor(f, 0), generation),
                    )
            context = []
            if c.overlap and pos:
                begin = max(0, pos - min(c.max_bytes // 4, 4194304))
                f.seek(begin)
                data = f.read(pos - begin)
                lines = data.split(b"\n")[:-1]
                if begin:
                    lines = lines[1:]
                cursor = pos
                for raw in reversed(lines[-c.overlap :]):
                    cursor -= len(raw) + 1
                    if len(raw) < c.max_line:
                        context.append((cursor, raw + b"\n"))
                context.reverse()
            f.seek(pos)
            rows = []
            total = 0
            while len(rows) < c.batch:
                line = f.readline(c.max_line + 1)
                if len(line) > c.max_line or len(line) > c.max_bytes:
                    raise ValueError("Размер строки")
                if not line.endswith(b"\n") or total + len(line) > c.max_bytes:
                    break
                rows.append((pos, line))
                pos += len(line)
                total += len(line)
            if not rows:
                return None
            checksum = anchor(f, pos)
        if interval:
            interval(generation, rows[0][0], pos)
        result = app.run((generation, rows), context)
        writer(result, c)
        with db:
            db.execute(
                "UPDATE checkpoints SET offset=?,anchor=? WHERE path=? AND generation=?",
                (pos, checksum, key, generation),
            )
        return result


def monitor(app, once=False, *, on_result=None, session=None):
    """Повторяет чтение с сохранением контекста и остановкой по прерыванию.

    Args:
        app: Конвейер анализа.
        once: Выполнить один цикл.
        on_result: Обработчик завершённого снимка.
        session: Объект сеанса.

    Returns:
        Результат одиночного цикла при наличии данных.
    """
    try:
        while True:
            try:
                result = (
                    tick(app)
                    if session is None
                    else tick(app, session.publish, interval=session.interval)
                )
            except FileNotFoundError:
                if once or (session and session.active):
                    raise
                result = None
            if session:
                session.active = False
            if result and on_result is not None:
                on_result(result)
            if once:
                return result
            if not result:
                time.sleep(app.c.poll)
    except KeyboardInterrupt:
        if session and session.active:
            raise
        return None
