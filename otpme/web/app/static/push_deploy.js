// The steps of a push token (push_steps.html), shared by the deploy page
// and the recovery page. The pages differ in how they talk to the
// server, so each hands in two functions:
//
//   begin(body)   sends the choice. Resolves to true once the OTP is on
//                 its way, to false if the page is being left. Throws an
//                 Error to show.
//   verify(otp)   sends the OTP and leaves the page. Throws an Error to
//                 show, with pushExpired set if the user has to start
//                 again.
(function () {
    'use strict';

    const STEPS = ['step-start', 'step-push', 'step-push-otp'];
    let page = null;

    function el(id) {
        return document.getElementById(id);
    }

    function i18n() {
        return el('push-i18n').dataset;
    }

    function setMessages(status, error) {
        el('deployStatus').textContent = status || '';
        el('deployError').textContent = error || '';
    }

    function showStep(step) {
        STEPS.forEach(id => {
            if (el(id)) el(id).classList.toggle('is-hidden', id !== step);
        });
        el(step === 'step-push' ? 'pushDeviceName' : 'pushOtp').focus();
    }

    function selectedOption() {
        const select = el('pushOption');
        return select.options[select.selectedIndex].dataset;
    }

    function updateAddress() {
        el('pushAddressBox').classList.toggle('is-hidden',
                selectedOption().pushTarget !== 'custom');
    }

    async function send() {
        setMessages();
        const option = selectedOption();
        const custom = option.pushTarget === 'custom';
        const address = el('pushAddress').value.trim();
        // Not trimmed, a blank may be part of it.
        const password = el('pushPassword').value;
        const confirmPassword = el('pushPasswordConfirm').value;
        // What the user calls it, the token may move to the settings card.
        const deviceName = el('pushDeviceName').value.trim();
        if (!deviceName) {
            setMessages('', i18n().labelNeedName);
            return;
        }
        if (custom && !address) {
            setMessages('', i18n().labelNeedAddress);
            return;
        }
        if (!password) {
            setMessages('', i18n().labelNeedPassword);
            return;
        }
        if (password !== confirmPassword) {
            setMessages('', i18n().labelPasswordsMismatch);
            return;
        }
        const btn = el('pushSendBtn');
        btn.disabled = true;
        setMessages(i18n().labelSendingOtp);
        try {
            const sent = await page.begin({
                token_type: 'otp_push',
                device_name: deviceName,
                push_type: option.pushType,
                push_target: option.pushTarget,
                push_address: custom ? address : '',
                push_password: password,
                push_password_confirm: confirmPassword,
            });
            if (!sent) return;
            el('pushOtp').value = '';
            el('pushVerifyBtn').disabled = false;
            showStep('step-push-otp');
            setMessages(i18n().labelOtpSent);
        } catch (e) {
            setMessages('', e.message || i18n().labelDeploymentFailed);
        } finally {
            btn.disabled = false;
        }
    }

    async function verify() {
        setMessages();
        const otp = el('pushOtp').value.trim();
        if (!otp) {
            setMessages('', i18n().labelNeedPushOtp);
            return;
        }
        const btn = el('pushVerifyBtn');
        btn.disabled = true;
        setMessages(i18n().labelVerifyingOtp);
        try {
            await page.verify(otp);
        } catch (e) {
            // Nothing left to type: choose again.
            if (e.pushExpired) showStep('step-push');
            setMessages('', e.message || i18n().labelVerifyFailed);
            btn.disabled = false;
        }
    }

    function onEnter(id, action) {
        el(id).addEventListener('keypress', function (e) {
            if (e.key === 'Enter') action();
        });
    }

    window.PushDeploy = {
        wire: function (functions) {
            // Only there when the page offers the type.
            if (!el('step-push')) return;
            page = functions;
            el('pushOption').addEventListener('change', updateAddress);
            el('pushSendBtn').addEventListener('click', send);
            el('pushVerifyBtn').addEventListener('click', verify);
            el('pushBackBtn').addEventListener('click', function () {
                setMessages();
                showStep('step-push');
            });
            onEnter('pushPasswordConfirm', send);
            onEnter('pushOtp', verify);
        },

        show: function () {
            showStep('step-push');
            updateAddress();
        },
    };
})();
