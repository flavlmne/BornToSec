<<<<<<< HEAD
# Guide de Remédiation - Vulnérabilités

## Table des matières
1. [XSS via Code Encoding](#1-xss-via-code-encoding)
2. [Stored XSS](#2-stored-xss)
3. [SQL Injection Union Attack](#3-sql-injection-union-attack)
4. [Recommandations Générales](#4-recommandations-générales)

---

## 1. XSS via Code Encoding

### 🔴 Vulnérabilité Identifiée

**Localisation** : `/?page=media&src=nsa`

**Problème** : Le paramètre `src` accepte des data URIs encodés en Base64 sans validation, permettant l'exécution de scripts arbitraires via la balise `<object>`.

**Payload exploité** :
```
/?page=media&src=data:text/html;base64,PHNjcmlwdD5hbGVydCgiWFNTIik8L3NjcmlwdD4=
```

### ✅ Solutions de Remédiation

#### 1.1 Validation stricte des sources (Priorité haute)

```php
<?php
// Whitelist des sources autorisées
$allowed_sources = [
    'nsa',
    'cia', 
    'fbi',
    // Ajouter uniquement les sources légitimes
];

$src = $_GET['src'] ?? '';

// Vérifier que la source est dans la whitelist
if (!in_array($src, $allowed_sources, true)) {
    die('Source non autorisée');
}

// Construire le chemin de manière sécurisée
$file_path = '/images/' . basename($src) . '.jpg';
```

#### 1.2 Validation du format avec Regex

```php
<?php
// N'accepter que des noms de fichiers alphanumériques simples
if (!preg_match('/^[a-zA-Z0-9_-]+$/', $src)) {
    throw new InvalidArgumentException('Format de source invalide');
}
```

#### 1.3 Bloquer les Data URIs

```php
<?php
// Interdire explicitement les data URIs
if (preg_match('/^data:/i', $src)) {
    die('Les data URIs ne sont pas autorisés');
}

// Interdire également les protocoles dangereux
$dangerous_protocols = ['javascript:', 'data:', 'vbscript:', 'file:'];
foreach ($dangerous_protocols as $protocol) {
    if (stripos($src, $protocol) === 0) {
        die('Protocole non autorisé');
    }
}
```

#### 1.4 Content Security Policy (CSP)

Ajouter des headers HTTP stricts :

```php
<?php
header("Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self';");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
```

#### 1.5 Alternative : Servir les fichiers via un script dédié

```php
<?php
// media.php
$allowed_files = [
    'nsa' => '/var/www/images/nsa.jpg',
    'cia' => '/var/www/images/cia.jpg',
];

$src = $_GET['src'] ?? '';

if (!isset($allowed_files[$src])) {
    http_response_code(404);
    exit;
}

$file = $allowed_files[$src];

if (!file_exists($file)) {
    http_response_code(404);
    exit;
}

header('Content-Type: image/jpeg');
header('X-Content-Type-Options: nosniff');
readfile($file);
```

---

## 2. Stored XSS

### 🔴 Vulnérabilité Identifiée

**Localisation** : Formulaire de feedback

**Problème** : 
- Filtrage insuffisant des balises HTML
- Stockage des données non sanitisées en base de données
- Ré-exécution du script à chaque chargement de page

**Payload exploité** :
```html
IMG """><SCRIPT>alert("XSS")</SCRIPT>"\>
```

### ✅ Solutions de Remédiation

#### 2.1 Encodage de sortie (Output Encoding) - ESSENTIEL

```php
<?php
// Lors de l'affichage des commentaires
function displayComment($comment) {
    // Toujours encoder les données utilisateur
    return htmlspecialchars($comment, ENT_QUOTES, 'UTF-8');
}

// Exemple d'utilisation
echo '<div class="comment">' . displayComment($userComment) . '</div>';
```

#### 2.2 Validation et Sanitisation en entrée

```php
<?php
// Validation côté serveur
function validateFeedback($name, $message) {
    $errors = [];
    
    // Validation du nom
    if (strlen($name) < 2 || strlen($name) > 50) {
        $errors[] = "Le nom doit contenir entre 2 et 50 caractères";
    }
    
    if (!preg_match('/^[a-zA-Z0-9\s\-\_]+$/u', $name)) {
        $errors[] = "Le nom contient des caractères invalides";
    }
    
    // Validation du message
    if (strlen($message) < 10 || strlen($message) > 1000) {
        $errors[] = "Le message doit contenir entre 10 et 1000 caractères";
    }
    
    // Supprimer toutes les balises HTML
    $message = strip_tags($message);
    
    return ['errors' => $errors, 'sanitized_message' => $message];
}
```

#### 2.3 Utilisation d'une bibliothèque de sanitisation

```php
<?php
// Utiliser HTML Purifier pour un nettoyage avancé
require_once 'HTMLPurifier.auto.php';

$config = HTMLPurifier_Config::createDefault();
$config->set('HTML.Allowed', ''); // Aucune balise HTML autorisée
// OU pour autoriser certaines balises safe :
// $config->set('HTML.Allowed', 'p,br,strong,em');

$purifier = new HTMLPurifier($config);
$clean_message = $purifier->purify($message);
```

#### 2.4 Content Security Policy (CSP) stricte

```php
<?php
// Header HTTP
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline';");
```

#### 2.5 Validation JavaScript côté client (défense en profondeur)

```javascript
// Validation côté client (ne remplace PAS la validation serveur)
function checkForm(form) {
    const name = form.name.value;
    const message = form.message.value;
    
    // Vérifier la longueur
    if (name.length < 2 || name.length > 50) {
        alert("Le nom doit contenir entre 2 et 50 caractères");
        return false;
    }
    
    if (message.length < 10 || message.length > 1000) {
        alert("Le message doit contenir entre 10 et 1000 caractères");
        return false;
    }
    
    // Vérifier les caractères suspects
    const dangerousPatterns = /<script|<iframe|javascript:|onerror=/i;
    if (dangerousPatterns.test(name) || dangerousPatterns.test(message)) {
        alert("Contenu suspect détecté");
        return false;
    }
    
    return true;
}
```

#### 2.6 Exemple complet de formulaire sécurisé

```php
<?php
// feedback.php
session_start();

// Protection CSRF
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        die('Erreur CSRF');
    }
    
    $name = $_POST['name'] ?? '';
    $message = $_POST['message'] ?? '';
    
    // Validation
    $validation = validateFeedback($name, $message);
    
    if (empty($validation['errors'])) {
        // Sanitisation supplémentaire
        $name = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
        $message = htmlspecialchars($validation['sanitized_message'], ENT_QUOTES, 'UTF-8');
        
        // Préparation de la requête (protection SQL Injection)
        $stmt = $pdo->prepare("INSERT INTO feedback (name, message, created_at) VALUES (?, ?, NOW())");
        $stmt->execute([$name, $message]);
        
        echo "Feedback enregistré avec succès";
    } else {
        foreach ($validation['errors'] as $error) {
            echo htmlspecialchars($error) . "<br>";
        }
    }
}

// Génération du token CSRF
$_SESSION['csrf_token'] = bin2hex(random_bytes(32));
?>

<form method="POST" onsubmit="return checkForm(this)">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <input type="text" name="name" required maxlength="50">
    <textarea name="message" required maxlength="1000"></textarea>
    <button type="submit">Envoyer</button>
</form>
```

---

## 3. SQL Injection Union Attack

### 🔴 Vulnérabilité Identifiée

**Localisation** : 
- Formulaire de recherche de membres
- Formulaire de recherche d'images

**Problème** : Les requêtes SQL sont construites avec concaténation directe des entrées utilisateur sans préparation.

**Payloads exploités** :
```sql
1 OR 1=1 UNION SELECT NULL, NULL--
1 UNION SELECT table_name, column_name FROM information_schema.columns--
1 UNION SELECT CONCAT(username, ':', password), NULL FROM users--
```

### ✅ Solutions de Remédiation

#### 3.1 Prepared Statements (PDO) - SOLUTION PRIORITAIRE

```php
<?php
// ❌ VULNÉRABLE - Ne JAMAIS faire ceci
$search = $_GET['search'];
$query = "SELECT * FROM users WHERE name LIKE '%" . $search . "%'";
$result = mysqli_query($conn, $query);

// ✅ SÉCURISÉ - Utiliser des requêtes préparées
$search = $_GET['search'] ?? '';

try {
    $pdo = new PDO('mysql:host=localhost;dbname=darkly', 'user', 'password', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false, // Vraies requêtes préparées
    ]);
    
    $stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search");
    $stmt->execute(['search' => "%$search%"]);
    
    $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
    
} catch (PDOException $e) {
    // Log l'erreur, ne pas l'afficher à l'utilisateur
    error_log($e->getMessage());
    die('Erreur de recherche');
}
```

#### 3.2 Prepared Statements (MySQLi)

```php
<?php
$search = $_GET['search'] ?? '';

$mysqli = new mysqli('localhost', 'user', 'password', 'darkly');

if ($mysqli->connect_error) {
    die('Erreur de connexion');
}

// Requête préparée
$stmt = $mysqli->prepare("SELECT id, name, email FROM users WHERE name LIKE ?");

if (!$stmt) {
    die('Erreur de préparation');
}

$search_param = "%$search%";
$stmt->bind_param("s", $search_param);
$stmt->execute();

$result = $stmt->get_result();
$users = $result->fetch_all(MYSQLI_ASSOC);

$stmt->close();
$mysqli->close();
```

#### 3.3 Validation et Whitelist pour les colonnes

```php
<?php
// Recherche avec tri personnalisé
$search = $_GET['search'] ?? '';
$sort_by = $_GET['sort'] ?? 'name';

// Whitelist des colonnes autorisées pour le tri
$allowed_columns = ['id', 'name', 'email', 'created_at'];

if (!in_array($sort_by, $allowed_columns, true)) {
    $sort_by = 'name'; // Valeur par défaut
}

// Requête préparée avec colonne validée
$stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search ORDER BY $sort_by");
$stmt->execute(['search' => "%$search%"]);
```

#### 3.4 Stored Procedures (Procédures Stockées)

```sql
-- Création de la procédure stockée
DELIMITER //

CREATE PROCEDURE SearchUsers(IN search_term VARCHAR(255))
BEGIN
    SELECT id, name, email 
    FROM users 
    WHERE name LIKE CONCAT('%', search_term, '%')
    LIMIT 50;
END //

DELIMITER ;
```

```php
<?php
// Appel de la procédure stockée
$search = $_GET['search'] ?? '';

$stmt = $pdo->prepare("CALL SearchUsers(:search)");
$stmt->execute(['search' => $search]);
$results = $stmt->fetchAll(PDO::FETCH_ASSOC);
```

#### 3.5 ORM (Object-Relational Mapping)

```php
<?php
// Exemple avec Doctrine (ORM PHP)
use Doctrine\ORM\EntityManager;

$search = $_GET['search'] ?? '';

$qb = $entityManager->createQueryBuilder();
$qb->select('u')
   ->from('User', 'u')
   ->where('u.name LIKE :search')
   ->setParameter('search', "%$search%")
   ->setMaxResults(50);

$users = $qb->getQuery()->getResult();
```

#### 3.6 Principe de moindre privilège

```sql
-- Créer un utilisateur avec droits limités
CREATE USER 'darkly_web'@'localhost' IDENTIFIED BY 'strong_password';

-- N'accorder que les permissions nécessaires
GRANT SELECT ON darkly.users TO 'darkly_web'@'localhost';
GRANT SELECT ON darkly.images_list TO 'darkly_web'@'localhost';

-- Interdire l'accès aux tables système
REVOKE ALL ON information_schema.* FROM 'darkly_web'@'localhost';

FLUSH PRIVILEGES;
```

#### 3.7 Filtrage et validation supplémentaires

```php
<?php
function validateSearchInput($search) {
    // Longueur maximale
    if (strlen($search) > 100) {
        throw new InvalidArgumentException('Recherche trop longue');
    }
    
    // Détecter les patterns SQL suspects
    $sql_patterns = [
        '/(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b)/i',
        '/--/',
        '/#/',
        '/\/\*/',
        '/\*\//',
        '/;/',
        '/0x[0-9a-f]+/i', // Hexadécimal
    ];
    
    foreach ($sql_patterns as $pattern) {
        if (preg_match($pattern, $search)) {
            throw new InvalidArgumentException('Caractères interdits détectés');
        }
    }
    
    return trim($search);
}

// Utilisation
try {
    $search = validateSearchInput($_GET['search'] ?? '');
    
    $stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search");
    $stmt->execute(['search' => "%$search%"]);
    
} catch (InvalidArgumentException $e) {
    die('Recherche invalide');
}
```

#### 3.8 Logging et monitoring

```php
<?php
// Logger les tentatives d'injection suspectes
function logSuspiciousActivity($input, $ip) {
    $log_entry = sprintf(
        "[%s] IP: %s - Tentative suspecte: %s\n",
        date('Y-m-d H:i:s'),
        $ip,
        $input
    );
    
    error_log($log_entry, 3, '/var/log/darkly/security.log');
    
    // Optionnel : Envoyer une alerte
    // mail('security@darkly.com', 'Alerte SQL Injection', $log_entry);
}

// Détecter et logger
$search = $_GET['search'] ?? '';
if (preg_match('/(\bUNION\b|\bSELECT\b)/i', $search)) {
    logSuspiciousActivity($search, $_SERVER['REMOTE_ADDR']);
    die('Requête bloquée');
}
```

---

## 4. Recommandations Générales

### 4.1 Configuration PHP sécurisée

```ini
; php.ini
display_errors = Off
log_errors = On
error_log = /var/log/php/error.log

expose_php = Off
allow_url_fopen = Off
allow_url_include = Off

session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Strict
```

### 4.2 Headers de sécurité HTTP

```php
<?php
// security_headers.php - À inclure sur toutes les pages
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");

// CSP stricte
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self';");
```

### 4.3 Protection CSRF

```php
<?php
// Génération du token
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Dans le formulaire
?>
<form method="POST">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <!-- autres champs -->
</form>

<?php
// Validation
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        die('Erreur CSRF');
    }
    // Traiter le formulaire
}
```

### 4.4 Rate Limiting

```php
<?php
// Limiter les tentatives de recherche
function checkRateLimit($ip, $max_requests = 60, $time_window = 60) {
    $cache_key = "rate_limit:$ip";
    
    // Utiliser Redis ou APCu
    $requests = apcu_fetch($cache_key);
    
    if ($requests === false) {
        apcu_store($cache_key, 1, $time_window);
        return true;
    }
    
    if ($requests >= $max_requests) {
        return false;
    }
    
    apcu_inc($cache_key);
    return true;
}

if (!checkRateLimit($_SERVER['REMOTE_ADDR'])) {
    http_response_code(429);
    die('Trop de requêtes, réessayez plus tard');
}
```

### 4.5 WAF (Web Application Firewall)

Considérer l'installation de :
- **ModSecurity** avec OWASP Core Rule Set
- **Cloudflare** pour la protection DDoS et WAF cloud
- **Fail2ban** pour bloquer les IPs malveillantes

### 4.6 Audit et Tests réguliers

```bash
# Scanner de vulnérabilités
sqlmap -u "http://darkly/?page=search&search=test" --batch

# Scanner XSS
xsser -u "http://darkly/?page=media&src=test"

# Audit de code
# Utiliser PHPStan, Psalm ou SonarQube
phpstan analyse src/ --level=8
=======
# Guide de Remédiation - Vulnérabilités

## Table des matières
1. [XSS via Code Encoding](#1-xss-via-code-encoding)
2. [Stored XSS](#2-stored-xss)
3. [SQL Injection Union Attack](#3-sql-injection-union-attack)
4. [Recommandations Générales](#4-recommandations-générales)

---

## 1. XSS via Code Encoding

### 🔴 Vulnérabilité Identifiée

**Localisation** : `/?page=media&src=nsa`

**Problème** : Le paramètre `src` accepte des data URIs encodés en Base64 sans validation, permettant l'exécution de scripts arbitraires via la balise `<object>`.

**Payload exploité** :
```
/?page=media&src=data:text/html;base64,PHNjcmlwdD5hbGVydCgiWFNTIik8L3NjcmlwdD4=
```

### ✅ Solutions de Remédiation

#### 1.1 Validation stricte des sources (Priorité haute)

```php
<?php
// Whitelist des sources autorisées
$allowed_sources = [
    'nsa',
    'cia', 
    'fbi',
    // Ajouter uniquement les sources légitimes
];

$src = $_GET['src'] ?? '';

// Vérifier que la source est dans la whitelist
if (!in_array($src, $allowed_sources, true)) {
    die('Source non autorisée');
}

// Construire le chemin de manière sécurisée
$file_path = '/images/' . basename($src) . '.jpg';
```

#### 1.2 Validation du format avec Regex

```php
<?php
// N'accepter que des noms de fichiers alphanumériques simples
if (!preg_match('/^[a-zA-Z0-9_-]+$/', $src)) {
    throw new InvalidArgumentException('Format de source invalide');
}
```

#### 1.3 Bloquer les Data URIs

```php
<?php
// Interdire explicitement les data URIs
if (preg_match('/^data:/i', $src)) {
    die('Les data URIs ne sont pas autorisés');
}

// Interdire également les protocoles dangereux
$dangerous_protocols = ['javascript:', 'data:', 'vbscript:', 'file:'];
foreach ($dangerous_protocols as $protocol) {
    if (stripos($src, $protocol) === 0) {
        die('Protocole non autorisé');
    }
}
```

#### 1.4 Content Security Policy (CSP)

Ajouter des headers HTTP stricts :

```php
<?php
header("Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self';");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
```

#### 1.5 Alternative : Servir les fichiers via un script dédié

```php
<?php
// media.php
$allowed_files = [
    'nsa' => '/var/www/images/nsa.jpg',
    'cia' => '/var/www/images/cia.jpg',
];

$src = $_GET['src'] ?? '';

if (!isset($allowed_files[$src])) {
    http_response_code(404);
    exit;
}

$file = $allowed_files[$src];

if (!file_exists($file)) {
    http_response_code(404);
    exit;
}

header('Content-Type: image/jpeg');
header('X-Content-Type-Options: nosniff');
readfile($file);
```

---

## 2. Stored XSS

### 🔴 Vulnérabilité Identifiée

**Localisation** : Formulaire de feedback

**Problème** : 
- Filtrage insuffisant des balises HTML
- Stockage des données non sanitisées en base de données
- Ré-exécution du script à chaque chargement de page

**Payload exploité** :
```html
IMG """><SCRIPT>alert("XSS")</SCRIPT>"\>
```

### ✅ Solutions de Remédiation

#### 2.1 Encodage de sortie (Output Encoding) - ESSENTIEL

```php
<?php
// Lors de l'affichage des commentaires
function displayComment($comment) {
    // Toujours encoder les données utilisateur
    return htmlspecialchars($comment, ENT_QUOTES, 'UTF-8');
}

// Exemple d'utilisation
echo '<div class="comment">' . displayComment($userComment) . '</div>';
```

#### 2.2 Validation et Sanitisation en entrée

```php
<?php
// Validation côté serveur
function validateFeedback($name, $message) {
    $errors = [];
    
    // Validation du nom
    if (strlen($name) < 2 || strlen($name) > 50) {
        $errors[] = "Le nom doit contenir entre 2 et 50 caractères";
    }
    
    if (!preg_match('/^[a-zA-Z0-9\s\-\_]+$/u', $name)) {
        $errors[] = "Le nom contient des caractères invalides";
    }
    
    // Validation du message
    if (strlen($message) < 10 || strlen($message) > 1000) {
        $errors[] = "Le message doit contenir entre 10 et 1000 caractères";
    }
    
    // Supprimer toutes les balises HTML
    $message = strip_tags($message);
    
    return ['errors' => $errors, 'sanitized_message' => $message];
}
```

#### 2.3 Utilisation d'une bibliothèque de sanitisation

```php
<?php
// Utiliser HTML Purifier pour un nettoyage avancé
require_once 'HTMLPurifier.auto.php';

$config = HTMLPurifier_Config::createDefault();
$config->set('HTML.Allowed', ''); // Aucune balise HTML autorisée
// OU pour autoriser certaines balises safe :
// $config->set('HTML.Allowed', 'p,br,strong,em');

$purifier = new HTMLPurifier($config);
$clean_message = $purifier->purify($message);
```

#### 2.4 Content Security Policy (CSP) stricte

```php
<?php
// Header HTTP
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline';");
```

#### 2.5 Validation JavaScript côté client (défense en profondeur)

```javascript
// Validation côté client (ne remplace PAS la validation serveur)
function checkForm(form) {
    const name = form.name.value;
    const message = form.message.value;
    
    // Vérifier la longueur
    if (name.length < 2 || name.length > 50) {
        alert("Le nom doit contenir entre 2 et 50 caractères");
        return false;
    }
    
    if (message.length < 10 || message.length > 1000) {
        alert("Le message doit contenir entre 10 et 1000 caractères");
        return false;
    }
    
    // Vérifier les caractères suspects
    const dangerousPatterns = /<script|<iframe|javascript:|onerror=/i;
    if (dangerousPatterns.test(name) || dangerousPatterns.test(message)) {
        alert("Contenu suspect détecté");
        return false;
    }
    
    return true;
}
```

#### 2.6 Exemple complet de formulaire sécurisé

```php
<?php
// feedback.php
session_start();

// Protection CSRF
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        die('Erreur CSRF');
    }
    
    $name = $_POST['name'] ?? '';
    $message = $_POST['message'] ?? '';
    
    // Validation
    $validation = validateFeedback($name, $message);
    
    if (empty($validation['errors'])) {
        // Sanitisation supplémentaire
        $name = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
        $message = htmlspecialchars($validation['sanitized_message'], ENT_QUOTES, 'UTF-8');
        
        // Préparation de la requête (protection SQL Injection)
        $stmt = $pdo->prepare("INSERT INTO feedback (name, message, created_at) VALUES (?, ?, NOW())");
        $stmt->execute([$name, $message]);
        
        echo "Feedback enregistré avec succès";
    } else {
        foreach ($validation['errors'] as $error) {
            echo htmlspecialchars($error) . "<br>";
        }
    }
}

// Génération du token CSRF
$_SESSION['csrf_token'] = bin2hex(random_bytes(32));
?>

<form method="POST" onsubmit="return checkForm(this)">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <input type="text" name="name" required maxlength="50">
    <textarea name="message" required maxlength="1000"></textarea>
    <button type="submit">Envoyer</button>
</form>
```

---

## 3. SQL Injection Union Attack

### 🔴 Vulnérabilité Identifiée

**Localisation** : 
- Formulaire de recherche de membres
- Formulaire de recherche d'images

**Problème** : Les requêtes SQL sont construites avec concaténation directe des entrées utilisateur sans préparation.

**Payloads exploités** :
```sql
1 OR 1=1 UNION SELECT NULL, NULL--
1 UNION SELECT table_name, column_name FROM information_schema.columns--
1 UNION SELECT CONCAT(username, ':', password), NULL FROM users--
```

### ✅ Solutions de Remédiation

#### 3.1 Prepared Statements (PDO) - SOLUTION PRIORITAIRE

```php
<?php
// ❌ VULNÉRABLE - Ne JAMAIS faire ceci
$search = $_GET['search'];
$query = "SELECT * FROM users WHERE name LIKE '%" . $search . "%'";
$result = mysqli_query($conn, $query);

// ✅ SÉCURISÉ - Utiliser des requêtes préparées
$search = $_GET['search'] ?? '';

try {
    $pdo = new PDO('mysql:host=localhost;dbname=darkly', 'user', 'password', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false, // Vraies requêtes préparées
    ]);
    
    $stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search");
    $stmt->execute(['search' => "%$search%"]);
    
    $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
    
} catch (PDOException $e) {
    // Log l'erreur, ne pas l'afficher à l'utilisateur
    error_log($e->getMessage());
    die('Erreur de recherche');
}
```

#### 3.2 Prepared Statements (MySQLi)

```php
<?php
$search = $_GET['search'] ?? '';

$mysqli = new mysqli('localhost', 'user', 'password', 'darkly');

if ($mysqli->connect_error) {
    die('Erreur de connexion');
}

// Requête préparée
$stmt = $mysqli->prepare("SELECT id, name, email FROM users WHERE name LIKE ?");

if (!$stmt) {
    die('Erreur de préparation');
}

$search_param = "%$search%";
$stmt->bind_param("s", $search_param);
$stmt->execute();

$result = $stmt->get_result();
$users = $result->fetch_all(MYSQLI_ASSOC);

$stmt->close();
$mysqli->close();
```

#### 3.3 Validation et Whitelist pour les colonnes

```php
<?php
// Recherche avec tri personnalisé
$search = $_GET['search'] ?? '';
$sort_by = $_GET['sort'] ?? 'name';

// Whitelist des colonnes autorisées pour le tri
$allowed_columns = ['id', 'name', 'email', 'created_at'];

if (!in_array($sort_by, $allowed_columns, true)) {
    $sort_by = 'name'; // Valeur par défaut
}

// Requête préparée avec colonne validée
$stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search ORDER BY $sort_by");
$stmt->execute(['search' => "%$search%"]);
```

#### 3.4 Stored Procedures (Procédures Stockées)

```sql
-- Création de la procédure stockée
DELIMITER //

CREATE PROCEDURE SearchUsers(IN search_term VARCHAR(255))
BEGIN
    SELECT id, name, email 
    FROM users 
    WHERE name LIKE CONCAT('%', search_term, '%')
    LIMIT 50;
END //

DELIMITER ;
```

```php
<?php
// Appel de la procédure stockée
$search = $_GET['search'] ?? '';

$stmt = $pdo->prepare("CALL SearchUsers(:search)");
$stmt->execute(['search' => $search]);
$results = $stmt->fetchAll(PDO::FETCH_ASSOC);
```

#### 3.5 ORM (Object-Relational Mapping)

```php
<?php
// Exemple avec Doctrine (ORM PHP)
use Doctrine\ORM\EntityManager;

$search = $_GET['search'] ?? '';

$qb = $entityManager->createQueryBuilder();
$qb->select('u')
   ->from('User', 'u')
   ->where('u.name LIKE :search')
   ->setParameter('search', "%$search%")
   ->setMaxResults(50);

$users = $qb->getQuery()->getResult();
```

#### 3.6 Principe de moindre privilège

```sql
-- Créer un utilisateur avec droits limités
CREATE USER 'darkly_web'@'localhost' IDENTIFIED BY 'strong_password';

-- N'accorder que les permissions nécessaires
GRANT SELECT ON darkly.users TO 'darkly_web'@'localhost';
GRANT SELECT ON darkly.images_list TO 'darkly_web'@'localhost';

-- Interdire l'accès aux tables système
REVOKE ALL ON information_schema.* FROM 'darkly_web'@'localhost';

FLUSH PRIVILEGES;
```

#### 3.7 Filtrage et validation supplémentaires

```php
<?php
function validateSearchInput($search) {
    // Longueur maximale
    if (strlen($search) > 100) {
        throw new InvalidArgumentException('Recherche trop longue');
    }
    
    // Détecter les patterns SQL suspects
    $sql_patterns = [
        '/(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b)/i',
        '/--/',
        '/#/',
        '/\/\*/',
        '/\*\//',
        '/;/',
        '/0x[0-9a-f]+/i', // Hexadécimal
    ];
    
    foreach ($sql_patterns as $pattern) {
        if (preg_match($pattern, $search)) {
            throw new InvalidArgumentException('Caractères interdits détectés');
        }
    }
    
    return trim($search);
}

// Utilisation
try {
    $search = validateSearchInput($_GET['search'] ?? '');
    
    $stmt = $pdo->prepare("SELECT id, name, email FROM users WHERE name LIKE :search");
    $stmt->execute(['search' => "%$search%"]);
    
} catch (InvalidArgumentException $e) {
    die('Recherche invalide');
}
```

#### 3.8 Logging et monitoring

```php
<?php
// Logger les tentatives d'injection suspectes
function logSuspiciousActivity($input, $ip) {
    $log_entry = sprintf(
        "[%s] IP: %s - Tentative suspecte: %s\n",
        date('Y-m-d H:i:s'),
        $ip,
        $input
    );
    
    error_log($log_entry, 3, '/var/log/darkly/security.log');
    
    // Optionnel : Envoyer une alerte
    // mail('security@darkly.com', 'Alerte SQL Injection', $log_entry);
}

// Détecter et logger
$search = $_GET['search'] ?? '';
if (preg_match('/(\bUNION\b|\bSELECT\b)/i', $search)) {
    logSuspiciousActivity($search, $_SERVER['REMOTE_ADDR']);
    die('Requête bloquée');
}
```

---

## 4. Recommandations Générales

### 4.1 Configuration PHP sécurisée

```ini
; php.ini
display_errors = Off
log_errors = On
error_log = /var/log/php/error.log

expose_php = Off
allow_url_fopen = Off
allow_url_include = Off

session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Strict
```

### 4.2 Headers de sécurité HTTP

```php
<?php
// security_headers.php - À inclure sur toutes les pages
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");

// CSP stricte
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self';");
```

### 4.3 Protection CSRF

```php
<?php
// Génération du token
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Dans le formulaire
?>
<form method="POST">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <!-- autres champs -->
</form>

<?php
// Validation
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        die('Erreur CSRF');
    }
    // Traiter le formulaire
}
```

### 4.4 Rate Limiting

```php
<?php
// Limiter les tentatives de recherche
function checkRateLimit($ip, $max_requests = 60, $time_window = 60) {
    $cache_key = "rate_limit:$ip";
    
    // Utiliser Redis ou APCu
    $requests = apcu_fetch($cache_key);
    
    if ($requests === false) {
        apcu_store($cache_key, 1, $time_window);
        return true;
    }
    
    if ($requests >= $max_requests) {
        return false;
    }
    
    apcu_inc($cache_key);
    return true;
}

if (!checkRateLimit($_SERVER['REMOTE_ADDR'])) {
    http_response_code(429);
    die('Trop de requêtes, réessayez plus tard');
}
```

### 4.5 WAF (Web Application Firewall)

Considérer l'installation de :
- **ModSecurity** avec OWASP Core Rule Set
- **Cloudflare** pour la protection DDoS et WAF cloud
- **Fail2ban** pour bloquer les IPs malveillantes

### 4.6 Audit et Tests réguliers

```bash
# Scanner de vulnérabilités
sqlmap -u "http://darkly/?page=search&search=test" --batch

# Scanner XSS
xsser -u "http://darkly/?page=media&src=test"

# Audit de code
# Utiliser PHPStan, Psalm ou SonarQube
phpstan analyse src/ --level=8
>>>>>>> 480e423 (Premier commit)
```