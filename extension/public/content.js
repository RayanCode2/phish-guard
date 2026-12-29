(() => {
  const hasPasswordField = document.querySelector('input[type="password"]') !== null;

  const cardRegex = /(card[-_]?number|cc[-_]?number|cvv|cvc|expir)/i;
  const inputs = Array.from(document.querySelectorAll("input"));
  const hasCardField = inputs.some((input) =>
    cardRegex.test(`${input.name} ${input.id} ${input.autocomplete} ${input.placeholder}`)
  );

  const currentHost = window.location.hostname;
  const forms = Array.from(document.querySelectorAll("form[action]"));
  const externalFormAction = forms.some((form) => {
    try {
      const actionUrl = new URL(form.getAttribute("action"), window.location.href);
      return actionUrl.hostname && actionUrl.hostname !== currentHost;
    } catch {
      return false;
    }
  });

  if (hasPasswordField || hasCardField || externalFormAction) {
    chrome.runtime.sendMessage({
      type: "DOM_SIGNALS",
      url: window.location.href,
      dom_signals: {
        has_password_field: hasPasswordField,
        has_card_field: hasCardField,
        external_form_action: externalFormAction,
      },
    });
  }
})();