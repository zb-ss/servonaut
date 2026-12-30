# Translations

One file per language, named after its code: `de.po` is German. The app itself
reads the compiled form in `src/servonaut/locale/<language>/LC_MESSAGES/`.

## Change a translation

1. Read the language's style guide (`de.md` for German). It lists the words to
   use for "vault", "fleet" and so on.
2. Edit the `.po` file in a gettext editor such as Poedit, or as text.
3. Build the compiled catalogue and commit both files:

   ```bash
   pip install -e ".[test]"
   python scripts/translations.py update de
   ```

4. Look at the result:

   ```bash
   SERVONAUT_LANGUAGE=de servonaut
   ```

`python scripts/translations.py check` counts the texts that are still missing
and names the ones the app refuses to show.

## Rules for every language

- `{name}`, `${name}`, tags such as `[bold]`, brackets and backslashes stay
  exactly as in the English text. Only their order may change. A translation
  that breaks this rule is ignored, and the app shows the English text.
- Never attach an ending to a value: it can be any server name or number.
- `{key}` is a key on the keyboard.
- Buttons and column titles have little room. Stay close to the English length.
- Command names, settings keys and what users type stay in English.

## When texts change in the source

`python scripts/translations.py update` collects the texts again. New ones are
added without a translation, and ones that are gone are removed.

## Start a language

`python scripts/translations.py update fr` creates `fr.po` with every text. Add
a style guide, `fr.md`, before translating.
