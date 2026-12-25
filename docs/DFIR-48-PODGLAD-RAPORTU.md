# DFIR-48: sprawdzenie zawartości przed zapisaniem raportu

Polecenie **Raport** w GUI pozwala wybrać HTML, PDF lub JSON, a potem
pokazuje okno **Sprawdź raport przed zapisem**. Widać format, miejsce
zapisu, strefę czasu, liczność głównych sekcji oraz próbki ścieżek
dowodów, źródeł artefaktów i treści notatek lub wniosków. Próbki pochodzą
z lokalnej bazy sprawy, odczytanej bez zapisu. Każda kategoria
pokazuje najwyżej trzy skrócone wpisy; nie otwiera plików dowodowych.

Można ustawić limit wierszy artefaktów (ten sam co `report --max-rows`)
oraz zdecydować o dołączeniu **zapisanych** odpowiedzi LLM. Ta opcja jest
domyślnie wyłączona, a gdy nie ma odpowiedzi, jest niedostępna. Podgląd nie
czyta zapisanych promptów i odpowiedzi, nie uruchamia modelu ani połączeń
sieciowych. Dołączenie odpowiedzi dotyczy istniejącego lokalnego wyniku
raportu i nie wysyła go dalej. **Anuluj** nie zapisuje raportu i nie dodaje
wpisu audytu.

Podgląd nie jest pełną kopią ani anonimizacją. Raport obejmuje całą sprawę,
a nie bieżące filtry tabel. Limity nie ukrywają notatek, lokalnych ścieżek
ani danych osobowych z innych sekcji: podsumowania nadal liczone są z całej
sprawy. Wygenerowany plik korzysta z jej bieżącego stanu; jeśli sprawa
zmieniła się od momentu pokazania podglądu, wynik może być inny.
Przed przekazaniem sprawdź ostateczny plik. Tryb CLI pozostaje skryptowalny
i nie otwiera okna.
