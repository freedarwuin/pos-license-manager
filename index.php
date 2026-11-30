<?php
/**
 * POS License Manager — panel privado de administración de licencias.
 * Compatible con PHP 5.4+ (requiere cURL y OpenSSL).
 */
$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && strtolower((string) $_SERVER['HTTPS']) !== 'off';
// La forma de array de session_set_cookie_params solo existe en PHP 7+.
session_set_cookie_params(0, '/', '', $isHttps, true);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, private');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");

function envValue($name)
{
    $value = getenv($name);
    return $value === false ? '' : trim((string) $value);
}

function escapeHtml($value)
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function secureRandomBytes($length)
{
    if (function_exists('random_bytes')) {
        return random_bytes($length);
    }
    if (!function_exists('openssl_random_pseudo_bytes')) {
        throw new RuntimeException('La extensión PHP OpenSSL es necesaria para generar claves seguras.');
    }
    $strong = false;
    $bytes = openssl_random_pseudo_bytes($length, $strong);
    if ($bytes === false || !$strong) {
        throw new RuntimeException('No se pudo generar una clave aleatoria segura.');
    }
    return $bytes;
}

function constantTimeEquals($known, $provided)
{
    if (function_exists('hash_equals')) {
        return hash_equals((string) $known, (string) $provided);
    }
    $known = (string) $known;
    $provided = (string) $provided;
    if (strlen($known) !== strlen($provided)) {
        return false;
    }
    $result = 0;
    for ($i = 0; $i < strlen($known); $i++) {
        $result |= ord($known[$i]) ^ ord($provided[$i]);
    }
    return $result === 0;
}

function setFlash($type, $message, $licenseKey)
{
    $_SESSION['flash'] = array('type' => $type, 'message' => $message, 'license_key' => $licenseKey);
}

function redirectHome()
{
    header('Location: ' . strtok((string) $_SERVER['REQUEST_URI'], '?'));
    exit;
}

function requireCsrf()
{
    $submitted = isset($_POST['csrf_token']) ? (string) $_POST['csrf_token'] : '';
    $stored = isset($_SESSION['csrf_token']) ? (string) $_SESSION['csrf_token'] : '';
    if ($submitted === '' || $stored === '' || !constantTimeEquals($stored, $submitted)) {
        http_response_code(400);
        exit('Solicitud inválida. Recarga la página e inténtalo de nuevo.');
    }
}

function supabaseRequest($method, $path, $payload)
{
    $baseUrl = rtrim(envValue('SUPABASE_URL'), '/');
    $serviceKey = envValue('SUPABASE_SERVICE_ROLE_KEY');
    $parts = $baseUrl !== '' ? parse_url($baseUrl) : false;
    if ($parts === false || empty($parts['host']) || strtolower(isset($parts['scheme']) ? $parts['scheme'] : '') !== 'https'
        || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
        throw new RuntimeException('Configura SUPABASE_URL con la URL HTTPS del proyecto.');
    }
    if ($serviceKey === '') {
        throw new RuntimeException('Falta configurar SUPABASE_SERVICE_ROLE_KEY en el servidor.');
    }
    if (strpos($serviceKey, 'sb_publishable_') === 0) {
        throw new RuntimeException('La clave configurada no tiene permisos de administración.');
    }
    if (!function_exists('curl_init')) {
        throw new RuntimeException('La extensión PHP cURL no está habilitada.');
    }

    $url = $baseUrl . '/rest/v1/' . ltrim($path, '/');
    $curl = curl_init($url);
    $headers = array(
        'apikey: ' . $serviceKey,
        'Authorization: Bearer ' . $serviceKey,
        'Accept: application/json'
    );
    $options = array(
        CURLOPT_CUSTOMREQUEST => strtoupper($method),
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 15,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2
    );
    if ($payload !== null) {
        $body = json_encode($payload);
        if ($body === false) {
            throw new RuntimeException('No se pudo preparar la solicitud.');
        }
        $options[CURLOPT_POSTFIELDS] = $body;
        $options[CURLOPT_HTTPHEADER][] = 'Content-Type: application/json';
        $options[CURLOPT_HTTPHEADER][] = 'Prefer: return=minimal';
    }
    curl_setopt_array($curl, $options);
    $response = curl_exec($curl);
    $curlError = curl_error($curl);
    $status = (int) curl_getinfo($curl, CURLINFO_HTTP_CODE);
    curl_close($curl);

    if ($response === false) {
        error_log('[license-manager] Supabase connection failed: ' . $curlError);
        throw new RuntimeException('No fue posible conectar con Supabase. Revisa la conexión del servidor.');
    }
    if ($status < 200 || $status >= 300) {
        error_log('[license-manager] Supabase returned HTTP ' . $status . ' for ' . strtoupper($method) . ' ' . strtok($path, '?'));
        if ($status === 404) {
            throw new RuntimeException('No se encontró el esquema de licencias. Ejecuta supabase/licensing.sql en el proyecto.');
        }
        throw new RuntimeException('Supabase rechazó la operación. Verifica las tablas y permisos del proyecto.');
    }
    if ($response === '' || $status === 204) {
        return array();
    }
    $data = json_decode($response, true);
    if (!is_array($data)) {
        throw new RuntimeException('Supabase devolvió una respuesta inesperada.');
    }
    return $data;
}

function installationRows()
{
    $path = 'pos_installations?select=installation_id,license_type,status,started_at,expires_at,updated_at&order=updated_at.desc&limit=500';
    return supabaseRequest('GET', $path, null);
}

$adminPassword = envValue('ADMIN_PASSWORD');
$configError = '';
if ($adminPassword === '') {
    $configError = 'Falta configurar ADMIN_PASSWORD en el entorno del servidor.';
}
if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(secureRandomBytes(32));
}

if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = isset($_POST['action']) ? (string) $_POST['action'] : '';

    if ($action === 'login') {
        $password = isset($_POST['password']) ? (string) $_POST['password'] : '';
        if ($adminPassword !== '' && constantTimeEquals($adminPassword, $password)) {
            session_regenerate_id(true);
            $_SESSION['authenticated'] = true;
            $_SESSION['csrf_token'] = bin2hex(secureRandomBytes(32));
            redirectHome();
        }
        usleep(300000);
        setFlash('error', 'Contraseña incorrecta.', null);
        redirectHome();
    }

    if (empty($_SESSION['authenticated'])) {
        http_response_code(401);
        exit('Inicia sesión para continuar.');
    }

    if ($action === 'logout') {
        $_SESSION = array();
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], '', (bool) $params['secure'], (bool) $params['httponly']);
        }
        session_destroy();
        redirectHome();
    }

    try {
        if ($action === 'generate') {
            // La clave completa solo se muestra esta vez; Supabase recibe únicamente su hash SHA-256.
            $key = strtoupper(bin2hex(secureRandomBytes(32)));
            $hash = hash('sha256', $key);
            supabaseRequest('POST', 'pos_license_keys', array('key_hash' => $hash, 'is_active' => true));
            setFlash('success', 'Licencia creada. Copia la clave ahora; no se volverá a mostrar.', $key);
        } elseif ($action === 'installation_status') {
            $id = isset($_POST['installation_id']) ? strtolower(trim((string) $_POST['installation_id'])) : '';
            $status = isset($_POST['status']) ? (string) $_POST['status'] : '';
            if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $id)
                || !in_array($status, array('active', 'suspended'), true)) {
                throw new RuntimeException('La instalación o el estado indicados no son válidos.');
            }
            $path = 'pos_installations?installation_id=eq.' . rawurlencode($id);
            supabaseRequest('PATCH', $path, array('status' => $status, 'updated_at' => gmdate('c')));
            setFlash('success', $status === 'suspended' ? 'Instalación suspendida.' : 'Instalación reactivada.', null);
        } else {
            throw new RuntimeException('Acción no reconocida.');
        }
    } catch (Exception $e) {
        setFlash('error', $e->getMessage(), null);
    }
    redirectHome();
}

$flash = isset($_SESSION['flash']) && is_array($_SESSION['flash']) ? $_SESSION['flash'] : null;
unset($_SESSION['flash']);
$authenticated = !empty($_SESSION['authenticated']);
$installations = array();
$loadError = '';
if ($authenticated) {
    try {
        $installations = installationRows();
    } catch (Exception $e) {
        $loadError = $e->getMessage();
    }
}

function effectiveStatus($row)
{
    if (isset($row['status']) && $row['status'] === 'suspended') {
        return 'suspended';
    }
    $expires = isset($row['expires_at']) ? strtotime((string) $row['expires_at']) : false;
    return $expires !== false && $expires <= time() ? 'expired' : 'active';
}

function formatDate($value)
{
    if (!$value) {
        return '—';
    }
    $timestamp = strtotime((string) $value);
    return $timestamp === false ? '—' : gmdate('d/m/Y H:i', $timestamp) . ' UTC';
}
?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light">
    <title>POS License Manager</title>
    <style>
        :root{font-family:Arial,Helvetica,sans-serif;color:#172033;background:#f4f6fb}*{box-sizing:border-box}body{margin:0;min-height:100vh}.topbar{background:#10182b;color:#fff;padding:18px max(24px,calc((100vw - 1180px)/2));display:flex;align-items:center;justify-content:space-between;gap:20px}.brand{display:flex;align-items:center;gap:12px;font-weight:bold}.brand-mark{width:38px;height:38px;border-radius:12px;background:#645cff;display:grid;place-items:center;font-size:20px}.topbar small{display:block;color:#aab4ca;font-weight:normal;margin-top:3px}.wrap{max-width:1180px;margin:42px auto;padding:0 24px}.heading{display:flex;justify-content:space-between;align-items:end;gap:20px;margin-bottom:24px}.heading h1{margin:0;font-size:32px}.heading p{margin:8px 0 0;color:#6b7487}.card{background:#fff;border:1px solid #e6eaf1;border-radius:18px;box-shadow:0 8px 30px #1720330a;padding:24px;margin-bottom:22px}.card h2{margin:0 0 7px;font-size:19px}.muted{color:#697386;font-size:14px;line-height:1.55}.generate-row{display:flex;justify-content:space-between;align-items:center;gap:20px}.button{border:0;border-radius:10px;padding:11px 16px;font:inherit;font-weight:bold;cursor:pointer;background:#5145e5;color:#fff;white-space:nowrap}.button:hover{background:#4034cb}.button.secondary{background:#eef1f7;color:#354056}.button.danger{background:#fff0f0;color:#b42336}.button:focus,input:focus{outline:3px solid #9c97ff;outline-offset:2px}.alert{border-radius:12px;padding:14px 16px;margin:0 0 18px;font-size:14px}.alert.error{background:#fff0f0;color:#a82132}.alert.success{background:#edf9f2;color:#17633a}.key-box{margin-top:16px;background:#f7f8ff;border:1px solid #dcd9ff;border-radius:12px;padding:16px}.key-box label{display:block;font-weight:bold;font-size:13px;margin-bottom:8px}.key-row{display:flex;gap:10px}.key-row code{flex:1;overflow-wrap:anywhere;background:#fff;border:1px solid #e2e5ed;border-radius:9px;padding:12px;color:#4338ca;font-size:14px}.key-note{font-size:12px;color:#697386;margin:9px 0 0}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:760px;text-align:left}th{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:#798295;padding:12px 10px;border-bottom:1px solid #e8ebf1}td{padding:15px 10px;border-bottom:1px solid #eef0f4;font-size:13px;vertical-align:middle}tr:last-child td{border-bottom:0}.uuid{font-family:monospace;font-size:12px;overflow-wrap:anywhere;max-width:230px}.badge{display:inline-block;padding:5px 9px;border-radius:99px;font-size:11px;font-weight:bold;text-transform:uppercase}.badge.active{background:#e9f8ef;color:#187344}.badge.expired{background:#fff4df;color:#9a5c00}.badge.suspended{background:#fff0f0;color:#ac2638}.badge.demo{background:#edf2ff;color:#4258a6}.badge.annual{background:#f1edff;color:#6446b5}.row-actions form{display:inline}.row-actions .button{padding:8px 11px;font-size:12px}.login{max-width:430px;margin:10vh auto}.login form{margin-top:22px}.login label{display:block;font-size:13px;font-weight:bold;margin-bottom:7px}.login input{width:100%;padding:12px;border:1px solid #d8deea;border-radius:10px;font:inherit;margin-bottom:14px}.empty{text-align:center;color:#697386;padding:38px 12px}.logout{padding:8px 12px;background:#ffffff18;color:#fff;border:1px solid #ffffff30;border-radius:9px;font:inherit;cursor:pointer}.footer-note{font-size:12px;color:#818a9b;margin-top:16px}@media(max-width:680px){.topbar{padding:14px 18px}.wrap{margin:26px auto;padding:0 16px}.card{padding:18px}.generate-row,.heading{align-items:flex-start;flex-direction:column}.key-row{flex-direction:column}.key-row .button{width:100%}.topbar small{display:none}}
    </style>
</head>
<body>
<header class="topbar">
    <div class="brand"><div class="brand-mark" aria-hidden="true">⌑</div><div>POS License Manager<small>Administración de licencias</small></div></div>
    <?php if ($authenticated): ?>
        <form method="post"><input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['csrf_token']); ?>"><input type="hidden" name="action" value="logout"><button class="logout" type="submit">Cerrar sesión</button></form>
    <?php endif; ?>
</header>
<main class="wrap">
<?php if (!$authenticated): ?>
    <section class="card login">
        <h1>Acceso administrativo</h1>
        <p class="muted">Inicia sesión para generar claves y gestionar las instalaciones registradas.</p>
        <?php if ($configError !== ''): ?><div class="alert error"><?php echo escapeHtml($configError); ?></div><?php endif; ?>
        <?php if ($flash): ?><div class="alert <?php echo escapeHtml($flash['type']); ?>" role="status"><?php echo escapeHtml($flash['message']); ?></div><?php endif; ?>
        <form method="post" autocomplete="on">
            <input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['csrf_token']); ?>"><input type="hidden" name="action" value="login">
            <label for="password">Contraseña administrativa</label><input id="password" name="password" type="password" autocomplete="current-password" required <?php echo $configError !== '' ? 'disabled' : ''; ?>>
            <button class="button" type="submit" <?php echo $configError !== '' ? 'disabled' : ''; ?>>Iniciar sesión</button>
        </form>
    </section>
<?php else: ?>
    <div class="heading"><div><h1>Panel de licencias</h1><p>Genera claves de activación y administra el estado de cada instalación.</p></div></div>
    <?php if ($flash): ?>
        <div class="alert <?php echo escapeHtml($flash['type']); ?>" role="status"><?php echo escapeHtml($flash['message']); ?>
        <?php if (!empty($flash['license_key'])): ?>
            <div class="key-box"><label for="issued-key">Clave de activación — se muestra una sola vez</label><div class="key-row"><code id="issued-key"><?php echo escapeHtml($flash['license_key']); ?></code><button class="button secondary" type="button" id="copy-key">Copiar clave</button></div><p class="key-note">Entrega esta clave al cliente por un canal privado. En Supabase solo se guarda su hash.</p></div>
        <?php endif; ?></div>
    <?php endif; ?>
    <?php if ($loadError !== ''): ?><div class="alert error" role="alert"><?php echo escapeHtml($loadError); ?></div><?php endif; ?>
    <section class="card generate-row">
        <div><h2>Emitir licencia anual</h2><div class="muted">Crea una clave aleatoria de un solo uso, compatible con el activador del POS.</div></div>
        <form method="post" onsubmit="return confirm('¿Generar una nueva clave anual? La clave solo se mostrará una vez.');"><input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['csrf_token']); ?>"><input type="hidden" name="action" value="generate"><button class="button" type="submit">＋ Generar licencia</button></form>
    </section>
    <section class="card">
        <h2>Instalaciones</h2><p class="muted">Se muestran hasta 500 instalaciones. El estado vencido se calcula usando la fecha de expiración.</p>
        <?php if (!$loadError && count($installations) === 0): ?><div class="empty">Todavía no hay instalaciones registradas.</div>
        <?php elseif (count($installations) > 0): ?>
        <div class="table-wrap"><table><thead><tr><th>UUID de instalación</th><th>Tipo</th><th>Estado</th><th>Vencimiento</th><th>Registrada</th><th>Acción</th></tr></thead><tbody>
        <?php foreach ($installations as $row): $status = effectiveStatus($row); $id = isset($row['installation_id']) ? (string) $row['installation_id'] : ''; ?>
            <tr><td class="uuid"><?php echo escapeHtml($id); ?></td><td><span class="badge <?php echo escapeHtml(isset($row['license_type']) ? $row['license_type'] : ''); ?>"><?php echo escapeHtml(isset($row['license_type']) ? $row['license_type'] : '—'); ?></span></td><td><span class="badge <?php echo escapeHtml($status); ?>"><?php echo $status === 'active' ? 'Activa' : ($status === 'expired' ? 'Vencida' : 'Suspendida'); ?></span></td><td><?php echo escapeHtml(formatDate(isset($row['expires_at']) ? $row['expires_at'] : null)); ?></td><td><?php echo escapeHtml(formatDate(isset($row['started_at']) ? $row['started_at'] : null)); ?></td><td class="row-actions">
            <?php if ($status === 'suspended'): ?><form method="post" onsubmit="return confirm('¿Reactivar esta instalación?');"><input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['csrf_token']); ?>"><input type="hidden" name="action" value="installation_status"><input type="hidden" name="installation_id" value="<?php echo escapeHtml($id); ?>"><input type="hidden" name="status" value="active"><button class="button secondary" type="submit">Reactivar</button></form>
            <?php else: ?><form method="post" onsubmit="return confirm('¿Suspender esta instalación? El POS dejará de permitir el acceso al validar la licencia.');"><input type="hidden" name="csrf_token" value="<?php echo escapeHtml($_SESSION['csrf_token']); ?>"><input type="hidden" name="action" value="installation_status"><input type="hidden" name="installation_id" value="<?php echo escapeHtml($id); ?>"><input type="hidden" name="status" value="suspended"><button class="button danger" type="submit">Suspender</button></form><?php endif; ?>
            </td></tr>
        <?php endforeach; ?>
        </tbody></table></div>
        <?php endif; ?>
        <p class="footer-note">Las claves se almacenan como SHA-256 y solo pueden activarse una vez. No compartas la contraseña administrativa.</p>
    </section>
<?php endif; ?>
</main>
<script>
var copyButton = document.getElementById('copy-key');
if (copyButton) copyButton.addEventListener('click', function () {
    var key = document.getElementById('issued-key').textContent.trim();
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(key).then(function () { copyButton.textContent = 'Copiada'; }, function () { window.prompt('Copia la clave de activación:', key); });
    } else {
        window.prompt('Copia la clave de activación:', key);
    }
});
</script>
</body>
</html>
