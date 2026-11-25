// Semgrep rule self-test for .semgrep/paycheck.yml (never compiled into the console). Each annotation comment
// names the rule that must (or must not, "ok") report the line below it.
export function RuleCases({ name, html }: { name: string; html: string }) {
  // ruleid: paycheck.web.no-local-storage
  const cached = localStorage.getItem('session');
  // ruleid: paycheck.web.no-local-storage
  window.localStorage.setItem('token', name);
  // ruleid: paycheck.web.session-storage
  sessionStorage.setItem('draft', name);
  // ruleid: paycheck.web.dynamic-code-execution
  eval(html);
  // ruleid: paycheck.web.dynamic-code-execution
  const fn = new Function('a', html);
  // ruleid: paycheck.web.dynamic-code-execution
  setTimeout('alert(1)', 10);
  // ok: paycheck.web.dynamic-code-execution
  setTimeout(() => fn(cached), 10);
  const el = document.getElementById('x')!;
  // ruleid: paycheck.web.dom-xss-sink
  el.innerHTML = html;
  // ruleid: paycheck.web.dom-xss-sink
  el.insertAdjacentHTML('beforeend', html);
  // ok: paycheck.web.dom-xss-sink
  el.textContent = html;
  // ruleid: paycheck.web.dangerously-set-inner-html
  const unsafe = <div dangerouslySetInnerHTML={{ __html: html }} />;
  // ruleid: paycheck.web.dangerously-set-inner-html
  const props = { dangerouslySetInnerHTML: { __html: html } };
  // ok: paycheck.web.dangerously-set-inner-html
  const safe = <div title={name}>{html}</div>;
  return (
    <div {...props}>
      {unsafe}
      {safe}
    </div>
  );
}
