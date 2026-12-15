"""Command for reviewing third-party Python modules before installation.

The command only downloads a replied .py document as bytes and performs static
AST analysis. It never imports, executes, or installs the inspected file.
"""
import logging

from herokutl.tl.types import Message

from .. import loader, utils
from security.plugin_audit import audit_source

logger = logging.getLogger(__name__)
MAX_PLUGIN_SIZE = 1_000_000


@loader.tds
class PluginAuditMod(loader.Module):
    """Static security review for third-party Python modules."""

    strings = {"name": "PluginAudit"}

    @loader.command(
        alias="audit",
        ru_doc="Ответьте на .py файл этой командой, чтобы проверить его перед установкой.",
    )
    async def audit_plugin(self, message: Message):
        """Reply to a Python file to run a static security review."""

        # Only the account owner can invoke this command through outgoing messages.
        if not message.out:
            return

        reply = await message.get_reply_message()
        if not reply or not getattr(reply, "file", None):
            return await utils.answer(
                message,
                "📎 Ответьте этой командой на документ с Python-файлом (.py).\n"
                "Я проверю его, но не буду запускать или устанавливать.",
            )

        filename = getattr(reply.file, "name", "") or "plugin.py"
        if not filename.lower().endswith(".py"):
            return await utils.answer(
                message,
                "❌ Поддерживаются только файлы .py.",
            )

        size = getattr(reply.file, "size", None)
        if size is not None and size > MAX_PLUGIN_SIZE:
            return await utils.answer(
                message,
                f"❌ Файл слишком большой. Максимум: {MAX_PLUGIN_SIZE // 1_000_000} МБ.",
            )

        status_message = await utils.answer(message, "🔎 Проверяю файл без его запуска…")
        try:
            raw = await reply.download_media(bytes)
            if not raw:
                return await utils.answer(status_message, "❌ Не удалось скачать файл.")
            if len(raw) > MAX_PLUGIN_SIZE:
                return await utils.answer(
                    status_message,
                    f"❌ Файл превышает лимит {MAX_PLUGIN_SIZE // 1_000_000} МБ.",
                )

            try:
                source = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                return await utils.answer(
                    status_message,
                    "❌ Файл не является корректным UTF-8 Python-файлом.",
                )

            report = audit_source(source, filename)
            labels = {
                "BLOCKED": "⛔ ОБНАРУЖЕНЫ БЛОКИРУЮЩИЕ ПРИЗНАКИ",
                "REVIEW": "⚠️ НУЖНА РУЧНАЯ ПРОВЕРКА",
                "NO_STATIC_FLAGS": "✅ ИЗВЕСТНЫХ ПРИЗНАКОВ НЕ НАЙДЕНО",
            }
            lines = [
                f"<b>Проверка:</b> {utils.escape_html(filename)}",
                f"<b>Результат:</b> {labels.get(report.status, report.status)}",
                f"<b>SHA-256:</b> <code>{report.sha256}</code>",
            ]

            if report.findings:
                lines.append("\n<b>Найденные признаки:</b>")
                for finding in report.findings[:20]:
                    lines.append(
                        f"• <b>{finding.severity}</b> · строка {finding.line}: "
                        f"{utils.escape_html(finding.message)}"
                    )
                if len(report.findings) > 20:
                    lines.append(f"… и ещё {len(report.findings) - 20} находок.")
            else:
                lines.append("\nАнализатор не обнаружил совпадений со своими правилами.")

            lines.append(
                "\n<i>Важно: это статический анализ, а не песочница. "
                "Он не гарантирует безопасность и может пропустить скрытое поведение. "
                "Файл не был установлен или запущен.</i>"
            )
            await utils.answer(status_message, "\n".join(lines))
        except Exception:
            logger.exception("Plugin audit command failed")
            await utils.answer(
                status_message,
                "❌ Не удалось проверить файл. Подробности сохранены в журнале.",
            )
