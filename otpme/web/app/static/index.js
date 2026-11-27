(function () {
    'use strict';

    function getI18n() {
        const el = document.getElementById('page-i18n');
        return el ? el.dataset : {};
    }

    // A tab opened while the click still counts: the SOTP takes a few
    // seconds, and a tab opened only once it is there may be taken for
    // a popup and blocked (Chrome lets about five seconds pass). It
    // says that it is loading until the form for the helper goes in.
    //
    // The blank tab takes the Content-Security-Policy of the portal
    // (style-src 'self'), so no inline style: the loading overlay of
    // the portal's own stylesheet, linked in.
    function openLoadingTab(label) {
        const newTab = window.open('', '_blank');
        if (!newTab) {
            return null;
        }
        const doc = newTab.document;
        doc.title = label;
        const css = document.querySelector('link[rel="stylesheet"][href*="otpme.css"]');
        if (css) {
            const link = doc.createElement('link');
            link.rel = 'stylesheet';
            link.href = css.href;
            doc.head.appendChild(link);
        }
        const overlay = doc.createElement('div');
        overlay.className = 'page-loading';
        const box = doc.createElement('div');
        box.className = 'page-loading-box';
        const spin = doc.createElement('div');
        spin.className = 'page-loading-spinner';
        const text = doc.createElement('div');
        text.id = 'otpme-loading-text';
        text.textContent = label;
        box.appendChild(spin);
        box.appendChild(text);
        overlay.appendChild(box);
        doc.body.appendChild(overlay);
        return newTab;
    }

    // What went wrong, in the tab that waited for it.
    function showTabError(tab, message) {
        try {
            const spin = tab.document.querySelector('.page-loading-spinner');
            if (spin) {
                spin.remove();
            }
            const text = tab.document.getElementById('otpme-loading-text');
            if (text) {
                text.textContent = message;
            }
        } catch (e) { /* closed meanwhile */ }
    }

    // Into <tab>, the one openLoadingTab() opened. Closed meanwhile,
    // the user gave up and nothing is opened. Without one (the browser
    // blocked it) a tab is opened now, as it was done before.
    function openTabAndSendPost(sso_url, data, tab) {
        if (tab && tab.closed) {
            return;
        }
        const newTab = tab ? tab : window.open('', '_blank');
        if (newTab) {
            const form = newTab.document.createElement('form');
            form.method = 'POST';
            form.action = sso_url;
            form.target = '_top';
            for (const key in data) {
                const input = newTab.document.createElement('input');
                input.type = 'hidden';
                input.name = key;
                input.value = data[key];
                form.appendChild(input);
            }
            newTab.document.body.appendChild(form);
            // Defense in depth: even with target="_top" the spawned
            // tab inherits an `opener` reference that the destination
            // origin could navigate via window.opener.location. Null
            // it before submitting so a hostile RP can't tab-nab us.
            try { newTab.opener = null; } catch (e) { /* cross-origin */ }
            form.submit();
        }
    }

    function addApps() {
        const pageData = document.getElementById('page-data').dataset;
        const i18n = getI18n();
        const appsUrl = pageData.urlApps;
        const sotpUrl = pageData.urlSotp;
        const username = pageData.username;

        fetchJSON(appsUrl)
            .then(async response => {
                const data = await response.json();
                if (!response.ok) {
                    if (data && data.redirect) {
                        window.location.href = data.redirect;
                        return null;
                    }
                    throw new Error((data && data.error) || i18n.labelFailedApps || 'Failed to load apps.');
                }
                return data;
            })
            .then(data => {
                if (!data) return;
                const tileContainer = document.getElementById('app-tiles');

                data.forEach(item => {
                    const tile = document.createElement('div');
                    tile.classList.add('app-tile');

                    if (item.logo_type) {
                        const picElement = document.createElement('img');
                        picElement.src = "data:" + item.logo_type + ";base64," + item.logo_data;
                        picElement.alt = item.app_name || "App";
                        tile.appendChild(picElement);
                    }

                    if (item.app_name) {
                        const appNameElement = document.createElement('div');
                        appNameElement.classList.add('app-name');
                        appNameElement.textContent = item.app_name;
                        tile.appendChild(appNameElement);
                    }

                    const openButton = document.createElement('button');
                    openButton.classList.add('btn', 'btn-primary', 'btn-small');
                    if (item.maintenance_mode) {
                        // Backend flagged the app's access group as
                        // disabled -- render the tile in a visibly
                        // inert state instead of dropping it, so the
                        // user knows the app exists and is offline
                        // for maintenance rather than silently gone.
                        tile.classList.add('is-maintenance');
                        openButton.textContent = i18n.labelMaintenance || 'Maintenance';
                        openButton.disabled = true;
                        tile.appendChild(openButton);
                        tileContainer.appendChild(tile);
                        return;
                    }
                    openButton.textContent = i18n.labelOpen || 'Open';
                    // Getting the SOTP takes a few seconds, and nothing
                    // on the page moved until the new tab came up. The
                    // button says so meanwhile, and a second click does
                    // not ask for a second SOTP.
                    function setLoading(loading) {
                        openButton.disabled = loading;
                        openButton.textContent = '';
                        if (loading) {
                            const spinner = document.createElement('span');
                            spinner.classList.add('btn-spinner');
                            spinner.setAttribute('aria-hidden', 'true');
                            openButton.appendChild(spinner);
                            openButton.appendChild(document.createTextNode(i18n.labelLoading || 'Loading...'));
                        } else {
                            openButton.textContent = i18n.labelOpen || 'Open';
                        }
                    }
                    openButton.addEventListener('click', () => {
                        // OIDC RPs handle SSO themselves -- the browser
                        // just needs to land on the RP, which then
                        // redirects to /oidc/authorize; the SSO cookie
                        // proves the user is already logged in.
                        if (item.oidc) {
                            window.open(item.login_url, '_blank');
                            return;
                        }
                        setLoading(true);
                        const loadingTab = openLoadingTab(i18n.labelLoading || 'Loading...');
                        fetchJSON(sotpUrl, {
                                method: 'POST',
                                body: JSON.stringify({access_group: item.app_ag}),
                            })
                            .then(async response => {
                                const data = await response.json();
                                if (!response.ok) {
                                    if (data && data.redirect) {
                                        // The session is gone: the portal
                                        // goes to the login, the waiting
                                        // tab has nothing left to show.
                                        if (loadingTab) {
                                            loadingTab.close();
                                        }
                                        window.location.href = data.redirect;
                                        return null;
                                    }
                                    throw new Error((data && data.error) || i18n.labelFailedSotp || 'Failed to get SOTP.');
                                }
                                return data;
                            })
                            .then(sotp => {
                                if (!sotp) return;
                                const login_data = {
                                    username: username,
                                    password: sotp,
                                    redirect_url: item.login_url,
                                    sso_popup: item.sso_popup,
                                    app_name: item.app_name,
                                };
                                openTabAndSendPost(item.helper_url, login_data, loadingTab);
                            })
                            .catch(error => {
                                console.error('Error fetching SOTP:', error);
                                if (loadingTab) {
                                    showTabError(loadingTab, error.message || i18n.labelFailedSotp || 'Failed to get SOTP.');
                                }
                            })
                            .finally(() => {
                                setLoading(false);
                            });
                    });
                    tile.appendChild(openButton);

                    tileContainer.appendChild(tile);
                });
            })
            .catch(error => {
                console.error('Error fetching apps:', error);
            });
    }

    document.addEventListener('DOMContentLoaded', addApps);
})();
