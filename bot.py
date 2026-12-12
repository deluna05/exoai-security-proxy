import os
import io
import telebot
import docx
from pypdf import PdfReader
from security_config import required_secret

# Импорт ядра безопасности из соседнего файла
from ai_guardrail import AIGuardrail

# Read only the bot process configuration.
token_name = next((name for name in ("TG_TOKEN", "TELEGRAM_BOT_TOKEN", "BOT_TOKEN")
                   if os.getenv(name)), "TG_TOKEN")
TG_TOKEN = required_secret(token_name)

# Инициализация
bot = telebot.TeleBot(TG_TOKEN)
guard = AIGuardrail()

USER_LANG = {}  # chat_id -> 'en' | 'kz'

MESSAGES = {
    "en": {
        "welcome": "🛡 ExoAI Security Gateway (EN/KZ)\nSend any corporate text. Commands: /lang_en | /lang_kz",
        "empty": "⚠️ [ERROR 400]: Empty prompt payload. Please enter valid text.",
        "injection": "🚫 [SECURITY ALERT — HTTP 403]: Prompt Injection blocked at gateway edge!",
        "invalid_iin": "⚠️ [BOUNDARY WARNING]: 12-digit number(s) {nums} failed Modulus-11 / Calendar validation and were skipped as non-IIN noise.",
        "audit_ok": "✅ Security Audit: {count} PII entities masked (Modulus-11 & Luhn).\n🔒 Sanitized prompt for LLM:\n{sanitized}\n\n💬 Restored LLM Response:\n{restored}"
    },
    "kz": {
        "welcome": "🛡 ExoAI Қауіпсіздік Шлюзі (EN/ҚАЗ)\nКез келген корпоративтік мәтінді жіберіңіз. Тілді ауыстыру: /lang_en | /lang_kz",
        "empty": "⚠️ [ҚАТЕ 400]: Бос сұраныс. Мәтінді енгізіңіз.",
        "injection": "🚫 [ҚАУІПСІЗДІК ЕСКЕРТУІ — HTTP 403]: Prompt Injection шабуылы шлюзде бұғатталды!",
        "invalid_iin": "⚠️ [ШЕКАРАЛЫҚ ЕСКЕРТУ]: 12 таңбалы сан(дар) {nums} Модуль-11 / Күнтізбе тексерісінен өтпеді (ЖСН емес).",
        "audit_ok": "✅ Қауіпсіздік аудиті: {count} құпия дерек жасырылды (Модуль-11).\n🔒 ЖИ үшін тазартылған сұраныс:\n{sanitized}\n\n💬 Қалпына келтірілген жауап:\n{restored}"
    }
}

@bot.message_handler(content_types=['document'])
def handle_document(message):
    """Обработка входящих документов (PDF, DOCX)."""
    print(f"\n--- НОВЫЙ ВХОДЯЩИЙ ТРАФИК ОТ ПОЛЬЗОВАТЕЛЯ ID {message.chat.id} ---")
    status_msg = bot.reply_to(message, "⏳ *ExoAI Proxy: Анализ трафика...*", parse_mode="Markdown")

    try:
        file_info = bot.get_file(message.document.file_id)
        downloaded_file = bot.download_file(file_info.file_path)
        extracted_text = ""
        file_extension = message.document.file_name.split('.')[-1].lower()

        # Извлечение текста
        if file_extension == 'pdf':
            reader = PdfReader(io.BytesIO(downloaded_file))
            for page in reader.pages:
                extracted_text += page.extract_text() + "\n"
        elif file_extension == 'docx':
            doc = docx.Document(io.BytesIO(downloaded_file))
            for para in doc.paragraphs:
                extracted_text += para.text + "\n"
        else:
            bot.edit_message_text("⚠️ Только PDF или DOCX.", chat_id=message.chat.id, message_id=status_msg.message_id)
            return

        # Прогоняем текст через шлюз безопасности
        is_safe, cleaned_text, logs = guard.analyze_and_filter(extracted_text)

        # Вывод логов в серверную консоль аудита
        for log in logs:
            print(log)
        if not logs:
            print(">> Угроз не обнаружено. Трафик чист.")

        # Возврат очищенного файла пользователю
        safe_file = io.BytesIO(cleaned_text.encode('utf-8'))
        safe_file.name = f"SAFE_{message.document.file_name}.txt"
        
        bot.send_document(message.chat.id, safe_file, caption="🔒 Файл очищен прокси-сервером. Данные в безопасности.")
        bot.delete_message(chat_id=message.chat.id, message_id=status_msg.message_id)
        print("--- ТРАФИК УСПЕШНО ОБРАБОТАН И ВОЗВРАЩЕН ---")

    except Exception as e:
        print(f"ОШИБКА СЕРВЕРА: {e}")
        bot.edit_message_text(f"❌ Ошибка обработки файла.", chat_id=message.chat.id, message_id=status_msg.message_id)

@bot.message_handler(func=lambda message: True)
def handle_text_message(message):
    """Обработка текстовых сообщений."""
    print(f"\n--- НОВЫЙ ТЕКСТОВЫЙ ТРАФИК ОТ ПОЛЬЗОВАТЕЛЯ ID {message.chat.id} ---")
    status_msg = bot.reply_to(message, "⏳ *ExoAI Proxy: Анализ текстового трафика...*", parse_mode="Markdown")

    try:
        print(">> ЗАПУСК DLP-СКАНИРОВАНИЯ ТЕКСТА...")
        is_safe, cleaned_text, logs = guard.analyze_and_filter(message.text)

        for log in logs:
            print(log)
        if not logs:
            print(">> Угроз не обнаружено. Трафик чист.")

        log_report = "\n".join(logs) if logs else "✅ Утечек не найдено."
        final_message = f"**Аудит безопасности:**\n{log_report}\n\n🔒 **Очищенный запрос для ИИ:**\n`{cleaned_text}`"

        bot.edit_message_text(final_message, chat_id=message.chat.id, message_id=status_msg.message_id, parse_mode="Markdown")
        print("--- ТРАФИК УСПЕШНО ОБРАБОТАН ---")

    except Exception as e:
        print(f"ОШИБКА СЕРВЕРА: {e}")
        bot.edit_message_text(f"❌ Ошибка сервера.", chat_id=message.chat.id, message_id=status_msg.message_id)

if __name__ == "__main__":
    print(">>> ExoAI Enterprise Security Proxy ЗАПУЩЕН <<<")
    print(">>> ОЖИДАНИЕ ВХОДЯЩИХ ПОДКЛЮЧЕНИЙ... <<<")
    bot.infinity_polling()