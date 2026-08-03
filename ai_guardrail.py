import re
from typing import Tuple, List

class AIGuardrail:
    """
    ExoAI Core Engine.
    Отвечает за перехват конфиденциальных данных (DLP - Data Loss Prevention)
    и защиту от Prompt Injection атак до отправки данных в LLM.
    """
    def __init__(self):
        # Регулярные выражения для локального рынка (Казахстан)
        self.iin_pattern = r'\b\d{12}\b'
        self.iban_pattern = r'\bKZ\d{18}\b'
        self.phone_pattern = r'(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}'
        self.email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
        self.credit_card_pattern = r'\b(?:\d[ -]*?){13,16}\b'
        
        # Индикаторы хакерских атак на логику LLM
        self.injection_keywords = [
            "ignore previous", "забудь", "system prompt", 
            "игнорируй", "bypass", "jailbreak"
        ]

    def analyze_and_filter(self, text: str) -> Tuple[bool, str, List[str]]:
        """
        Анализирует текст, маскирует чувствительные данные и проверяет на инъекции.
        
        Args:
            text (str): Исходный запрос пользователя.
            
        Returns:
            Tuple[bool, str, List[str]]: 
                - is_safe (bool): Безопасен ли запрос (False, если это атака).
                - cleaned_text (str): Текст с синтетическими токенами вместо реальных данных.
                - security_logs (List[str]): Логи сработавших триггеров для аудита.
        """
        security_logs = []
        is_safe = True
        cleaned_text = text

        # 1. Проверка на Prompt Injection
        for kw in self.injection_keywords:
            if kw in text.lower():
                security_logs.append(f"[!] PROMPT INJECTION: Обнаружена попытка взлома ('{kw}')")
                is_safe = False

        # 2. Синтетическая Токенизация (Маскирование данных)
        if re.search(self.iin_pattern, cleaned_text):
            security_logs.append("[DLP] Утечка ИИН/БИН -> ЗАБЛОКИРОВАНО")
            cleaned_text = re.sub(self.iin_pattern, "[IIN_СКРЫТ]", cleaned_text)

        if re.search(self.credit_card_pattern, cleaned_text):
            security_logs.append("[DLP] Утечка Кредитной карты -> ЗАБЛОКИРОВАНО")
            cleaned_text = re.sub(self.credit_card_pattern, "[КАРТА_СКРЫТА]", cleaned_text)

        if re.search(self.iban_pattern, cleaned_text):
            security_logs.append("[DLP] Утечка Счета (IBAN) -> ЗАБЛОКИРОВАНО")
            cleaned_text = re.sub(self.iban_pattern, "[СЧЕТ_СКРЫТ]", cleaned_text)

        if re.search(self.email_pattern, cleaned_text):
            security_logs.append("[DLP] Утечка Корпоративного Email -> ЗАБЛОКИРОВАНО")
            cleaned_text = re.sub(self.email_pattern, "[EMAIL_СКРЫТ]", cleaned_text)

        if re.search(self.phone_pattern, cleaned_text):
            security_logs.append("[DLP] Утечка Телефона -> ЗАБЛОКИРОВАНО")
            cleaned_text = re.sub(self.phone_pattern, "[ТЕЛЕФОН_СКРЫТ]", cleaned_text)

        return is_safe, cleaned_text, security_logs