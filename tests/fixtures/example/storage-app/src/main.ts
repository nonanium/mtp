import { announcement, notes, storage, theme } from "./storage.js";

const find = <T extends HTMLElement>(selector: string) =>
  document.querySelector<T>(selector)!;

/** Shows a value now and after every change. */
function show<T>(
  source: { subscribe(listener: () => void): unknown; getSnapshot(): T },
  render: (snapshot: T) => void,
): void {
  const update = () => render(source.getSnapshot());
  source.subscribe(update);
  update();
}

function report(work: Promise<void>): void {
  const error = find("#error");
  work.then(
    () => (error.hidden = true),
    (cause) => {
      error.textContent = String(cause);
      error.hidden = false;
    },
  );
}

function button(label: string, work: () => Promise<void>): HTMLButtonElement {
  const element = document.createElement("button");
  element.type = "button";
  element.textContent = label;
  element.onclick = () => report(work());
  return element;
}

function row(text: string, detail: string, ...actions: HTMLElement[]): HTMLElement {
  const item = document.createElement("li");
  const content = document.createElement("span");
  const note = document.createElement("small");
  content.textContent = text;
  note.textContent = detail;
  item.append(content, note, ...actions);
  return item;
}

const themeSelect = find<HTMLSelectElement>("#theme");
themeSelect.onchange = () =>
  report(theme.set(themeSelect.value as "system" | "light" | "dark"));
show(theme.observe(), ({ value = "system" }) => {
  themeSelect.value = value;
  document.documentElement.style.colorScheme =
    value === "system" ? "light dark" : value;
});

show(announcement.observe(), ({ value }) => {
  const element = find("#announcement");
  element.textContent = value ?? "";
  element.hidden = !value;
});

show(storage.status(), ({ state }) => {
  find("#status").textContent = state;
});

const stored = notes.observe();
const writes = storage.writes();

function renderNotes(): void {
  const { status, value: rows = [] } = stored.getSnapshot();
  const unsettled = writes.getSnapshot().value ?? [];
  const waiting = new Set(
    unsettled.filter(({ state }) => state !== "rejected").map(({ key }) => key),
  );

  find("#notes").replaceChildren(
    ...rows
      .toSorted((a, b) => b.value.CreatedAt - a.value.CreatedAt)
      .map(({ key, value }) =>
        row(
          value.Content,
          waiting.has(key) ? "waiting for the server" : "",
          button("Delete", () => notes.delete(key)),
        ),
      ),
  );
  find("#empty").hidden = status !== "ready" || rows.length > 0;

  const rejected = unsettled.filter(({ state }) => state === "rejected");
  find("#unsaved").hidden = rejected.length === 0;
  find("#unsaved ul").replaceChildren(
    ...rejected.map(({ id, action, error, value }) =>
      row(
        action === "set" ? (value as { Content: string }).Content : "Deletion",
        error ?? "",
        button("Retry", () => storage.retry(id)),
        button("Discard", () => storage.discard(id)),
      ),
    ),
  );
}
show(stored, renderNotes);
show(writes, renderNotes);

const older = notes.hasOlder();
const loadOlder = find<HTMLButtonElement>("#older");
loadOlder.onclick = () => report(notes.loadOlder());
show(older, ({ value }) => {
  loadOlder.hidden = !value;
});

const form = find<HTMLFormElement>("#add");
const input = find<HTMLInputElement>("#content");
form.onsubmit = (event) => {
  event.preventDefault();
  const now = Date.now();
  const note = {
    // The window of `notes` needs keys that sort by age.
    Id: `${String(now).padStart(16, "0")}-${crypto.randomUUID()}`,
    Content: input.value,
    CreatedAt: now,
  };
  form.reset();
  report(notes.set(note));
};
