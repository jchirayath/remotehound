/*
 * RemoteHound: paste what was copied last, whenever it was copied.
 *
 * Guacamole 1.6 reads this computer's clipboard only when its window gains focus
 * (and on load, copy and cut). Text copied while the session's tab already had
 * focus, or before switching tabs in a way that fires no focus event, never
 * reached the session, so Cmd+V / Ctrl+V pasted old text or nothing.
 *
 * This reads the clipboard again when Cmd or Ctrl goes down, which comes before
 * the V of a paste, and when the tab becomes visible. The read finishes before the
 * V is pressed, and Guacamole sends the clipboard ahead of the key on the same
 * connection. A text that has not changed is not sent again, so the remote
 * clipboard is not overwritten by every Ctrl key press.
 *
 * It reads only while the browser reports the clipboard permission as granted
 * (Chrome, Edge). Where it cannot tell, or would ask each time (Safari, Firefox
 * show a Paste button for every read), it does nothing and Guacamole behaves as
 * before. It also does nothing while a text field has focus, such as the
 * Clipboard box in Guacamole's menu. Only text is read. Nothing leaves the
 * browser except into the open session, exactly as Guacamole's own sync does.
 */
angular.module('remotehoundClipboard', []).run(['$injector', function remotehoundClipboard($injector) {

    var clipboardService = $injector.get('clipboardService');
    var ClipboardData = $injector.get('ClipboardData');
    var $rootScope = $injector.get('$rootScope');

    // No Permissions API, or one that does not know clipboard-read (the query rejects): stay off.
    var granted = false;
    if (navigator.permissions && navigator.permissions.query) {
        Promise.resolve().then(function query() {
            return navigator.permissions.query({ name: 'clipboard-read' });
        }).then(function permission(status) {
            granted = status.state === 'granted';
            status.onchange = function changed() {
                granted = status.state === 'granted';
            };
        }, angular.noop);
    }

    // The last text Guacamole holds, from either side.
    var last = null;
    $rootScope.$on('guacClipboard', function clipboardChanged(event, data) {
        if (data && data.type === 'text/plain')
            last = data.data;
    });

    var reading = false;
    var refresh = function refresh() {
        if (!granted || reading || !navigator.clipboard || !navigator.clipboard.readText)
            return;
        reading = true;
        navigator.clipboard.readText().then(function textRead(text) {
            if (text && text !== last) {
                last = text;
                clipboardService.setClipboard(new ClipboardData({ type: 'text/plain', data: text }));
            }
        }, angular.noop).finally(function done() {
            reading = false;
        });
    };

    // A visible text field of Guacamole's own (the menu's Clipboard box) keeps what is typed in it.
    // Keys for the session go through Guacamole's invisible 0×0 textarea (Guacamole.InputSink), which is not one.
    var editing = function editing(target) {
        return !!target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable === true)
            && (target.offsetWidth > 0 || target.offsetHeight > 0);
    };

    window.addEventListener('keydown', function modifierDown(e) {
        if ((e.key === 'Meta' || e.key === 'Control') && !editing(e.target))
            refresh();
    }, true);

    document.addEventListener('visibilitychange', function visible() {
        if (document.visibilityState === 'visible' && !editing(document.activeElement))
            refresh();
    });

}]);

angular.module('index').requires.push('remotehoundClipboard');
