/* The signed OIDC pending state is authoritative. This only conveys the
 * user's choice to the already-configured login initiation endpoint. */
document.addEventListener('DOMContentLoaded', () => {
    const checkbox = document.getElementById('remember-me');
    if (!checkbox) return;
    const links = [...document.querySelectorAll('a[data-oidc-login]')];
    const urls = links.map(link => new URL(link.getAttribute('href'), window.location.origin));
    function updateLinks() {
        links.forEach((link, index) => {
            const url = new URL(urls[index].href);
            if (checkbox.checked) url.searchParams.set('remember_me', '1');
            else url.searchParams.delete('remember_me');
            link.setAttribute('href', url.pathname + url.search);
        });
    }
    checkbox.addEventListener('change', updateLinks);
    updateLinks();
});
