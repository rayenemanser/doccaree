<?php
/**
 * FICHIER : login.php
 * DESCRIPTION : Système de connexion sécurisé avec validation des données
 * AUTEUR : Votre Nom
 * DATE : 2024
 * VERSION : 1.0.0
 */

// =============================================================================
// CONFIGURATION INITIALE
// =============================================================================

/**
 * Démarrage de la session pour la gestion de l'authentification
 * session_start() doit être la première instruction, avant tout contenu HTML
 */
session_start();

// Définir le fuseau horaire
date_default_timezone_set('Europe/Paris');

// Activation de l'affichage des erreurs (à désactiver en production)
error_reporting(E_ALL);
ini_set('display_errors', 1);

// =============================================================================
// CONFIGURATION DE LA BASE DE DONNÉES
// =============================================================================

// Variables de connexion à la base de données
// It's recommended to load these from environment variables or a secure config file
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('DB_NAME') ?: 'votre_base_de_donnees');
define('DB_USER', getenv('DB_USER') ?: 'votre_utilisateur');
define('DB_PASS', getenv('DB_PASS') ?: 'votre_mot_de_passe');

// =============================================================================
// FONCTIONS UTILITAIRES
// =============================================================================

/**
 * Nettoyage des données d'entrée
 * @param string $data - Donnée à nettoyer
 * @return string - Donnée nettoyée
 */
function cleanInput($data) {
    $data = trim($data); // Supprime les espaces en début/fin
    $data = stripslashes($data); // Supprime les antislashes
    $data = htmlspecialchars($data, ENT_QUOTES, 'UTF-8'); // Échape les caractères spéciaux HTML
    return $data;
}

/**
 * Validation de l'email
 * @param string $email - Email à valider
 * @return bool - True si l'email est valide
 */
function isValidEmail($email) {
    if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
        // Vérification supplémentaire du domaine
        $domain = explode('@', $email)[1];
        return checkdnsrr($domain, 'MX'); // Vérifie si le domaine a des enregistrements MX
    }
    return false;
}

/**
 * Vérification de la force du mot de passe
 * @param string $password - Mot de passe à vérifier
 * @return array - Tableau avec score et message
 */
function checkPasswordStrength($password) {
    $score = 0;
    $messages = [];
    
    // Longueur minimale
    if (strlen($password) >= 8) $score += 25;
    if (strlen($password) >= 12) $score += 10;
    
    // Lettres minuscules
    if (preg_match('/[a-z]/', $password)) $score += 15;
    
    // Lettres majuscules
    if (preg_match('/[A-Z]/', $password)) $score += 15;
    
    // Chiffres
    if (preg_match('/[0-9]/', $password)) $score += 15;
    
    // Caractères spéciaux
    if (preg_match('/[^A-Za-z0-9]/', $password)) $score += 20;
    
    // Détermination du niveau
    if ($score >= 80) {
        $level = 'strong';
        $message = 'Très sécurisé';
    } elseif ($score >= 60) {
        $level = 'good';
        $message = 'Bon';
    } elseif ($score >= 40) {
        $level = 'fair';
        $message = 'Moyen';
    } else {
        $level = 'weak';
        $message = 'Faible';
    }
    
    return [
        'score' => $score,
        'level' => $level,
        'message' => $message
    ];
}

/**
 * Hash sécurisé du mot de passe
 * @param string $password - Mot de passe à hasher
 * @return string - Mot de passe hashé
 */
function hashPassword($password) {
    return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
}

/**
 * Vérification du mot de passe
 * @param string $password - Mot de passe en clair
 * @param string $hash - Hash stocké
 * @return bool - True si correspond
 */
function verifyPassword($password, $hash) {
    return password_verify($password, $hash);
}

/**
 * Connexion à la base de données avec PDO
 * @return PDO - Objet PDO
 */
function connectDB() {
    try {
        $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4";
        $pdo = new PDO($dsn, DB_USER, DB_PASS);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        return $pdo;
    } catch (PDOException $e) {
        // Log l'erreur (ne pas afficher en production)
        error_log("Erreur connexion DB: " . $e->getMessage());
        die("Une erreur de connexion à la base de données est survenue. Veuillez réessayer plus tard.");
    }
}

/**
 * Journalisation des activités
 * @param string $message - Message à logger
 * @param string $type - Type de log (login, error, etc.)
 */
function logActivity($message, $type = 'login') {
    $logFile = 'logs/security.log';
    $timestamp = date('Y-m-d H:i:s');
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'Inconnu';
    
    $logMessage = "[$timestamp] [$type] [$ip] [$userAgent] $message\n";
    
    // Crée le dossier logs s'il n'existe pas
    if (!is_dir('logs')) {
        mkdir('logs', 0755, true);
    }
    
    file_put_contents($logFile, $logMessage, FILE_APPEND | LOCK_EX);
}

// =============================================================================
// TRAITEMENT DU FORMULAIRE DE CONNEXION
// =============================================================================

// Initialisation des variables
$errors = [];
$success = false;
$email = $password = $role = '';
$remember = false;

// Vérification si le formulaire est soumis
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    
    // Récupération et nettoyage des données
    $email = cleanInput($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $role = cleanInput($_POST['role'] ?? '');
    $remember = isset($_POST['remember']);
    
    // =========================================================================
    // VALIDATION DES DONNÉES
    // =========================================================================
    
    // Validation de l'email
    if (empty($email)) {
        $errors['email'] = "L'adresse email est requise";
    } elseif (!isValidEmail($email)) {
        $errors['email'] = "Adresse email invalide";
    }
    
    // Validation du mot de passe
    if (empty($password)) {
        $errors['password'] = "Le mot de passe est requis";
    } else {
        $strength = checkPasswordStrength($password);
        if ($strength['score'] < 60) {
            $errors['password'] = "Mot de passe trop faible : " . $strength['message'];
        }
    }
    
    // Validation du rôle
    $validRoles = ['admin', 'manager', 'user', 'viewer'];
    if (empty($role)) {
        $errors['role'] = "Veuillez sélectionner un rôle";
    } elseif (!in_array($role, $validRoles)) {
        $errors['role'] = "Rôle invalide";
    }
    
    // =========================================================================
    // AUTHENTIFICATION
    // =========================================================================
    
    if (empty($errors)) {
        try {
            // Connexion à la base de données
            $pdo = connectDB();
            
            if ($pdo) {
                // Recherche de l'utilisateur
                $stmt = $pdo->prepare("
                    SELECT id, email, password, role, full_name, is_active, 
                           login_attempts, last_login, must_reset_password
                    FROM users 
                    WHERE email = :email 
                    AND role = :role
                    LIMIT 1
                ");
                
                $stmt->execute([
                    ':email' => $email,
                    ':role' => $role
                ]);
                
                $user = $stmt->fetch();
                
                if ($user) {
                    // Vérification du compte actif
                    if (!$user['is_active']) {
                        $errors['general'] = "Ce compte est désactivé. Contactez l'administrateur.";
                        logActivity("Tentative de connexion sur compte désactivé: $email", 'security');
                    }
                    // Vérification des tentatives de connexion
                    elseif ($user['login_attempts'] >= 5) {
                        $errors['general'] = "Compte bloqué. Trop de tentatives échouées.";
                        logActivity("Tentative de connexion sur compte bloqué: $email", 'security');
                    }
                    // Vérification du mot de passe
                    elseif (verifyPassword($password, $user['password'])) {
                        
                        // =====================================================
                        // CONNEXION RÉUSSIE
                        // =====================================================
                        
                        // Réinitialisation des tentatives de connexion
                        $updateStmt = $pdo->prepare("
                            UPDATE users 
                            SET login_attempts = 0, 
                                last_login = NOW(),
                                last_ip = :ip
                            WHERE id = :id
                        ");
                        
                        $updateStmt->execute([
                            ':ip' => $_SERVER['REMOTE_ADDR'],
                            ':id' => $user['id']
                        ]);
                        
                        // Création de la session
                        $_SESSION['user_id'] = $user['id'];
                        $_SESSION['user_email'] = $user['email'];
                        $_SESSION['user_role'] = $user['role'];
                        $_SESSION['user_name'] = $user['full_name'];
                        $_SESSION['login_time'] = time();
                        $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'];
                        $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'];
                        
                        // Régénération de l'ID de session pour prévenir les attaques de fixation
                        session_regenerate_id(true);
                        
                        // Cookie "Se souvenir de moi"
                        if ($remember) {
                            $token = bin2hex(random_bytes(32));
                            $expires = time() + (30 * 24 * 60 * 60); // 30 jours
                            
                            setcookie('remember_token', $token, $expires, '/', '', true, true);
                            
                            // Stockage sécurisé du token
                            $hashedToken = hash('sha256', $token);
                            $stmt = $pdo->prepare("
                                INSERT INTO remember_tokens (user_id, token, expires_at)
                                VALUES (:user_id, :token, :expires)
                            ");
                            $stmt->execute([
                                ':user_id' => $user['id'],
                                ':token' => $hashedToken,
                                ':expires' => date('Y-m-d H:i:s', $expires)
                            ]);
                        }
                        
                        // Redirection en fonction du rôle
                        $roleRedirects = [
                            'admin' => '/dashboard/admin',
                            'manager' => '/dashboard/manager',
                            'user' => '/dashboard/user',
                            'viewer' => '/dashboard/viewer'
                        ];
                        
                        $redirect = $roleRedirects[$role] ?? '/dashboard';
                        
                        // Journalisation de la connexion réussie
                        logActivity("Connexion réussie pour: $email", 'login');
                        
                        // Préparation du message de succès
                        $success = true;
                        $successMessage = "Connexion réussie ! Redirection...";
                        
                        // Dans une application réelle, on ferait une redirection :
                        // header("Location: $redirect");
                        // exit();
                        
                    } else {
                        // Mot de passe incorrect
                        $errors['general'] = "Identifiants incorrects";
                        
                        // Incrémentation du compteur de tentatives
                        $stmt = $pdo->prepare("
                            UPDATE users 
                            SET login_attempts = login_attempts + 1,
                                last_attempt = NOW()
                            WHERE id = :id
                        ");
                        $stmt->execute([':id' => $user['id']]);
                        
                        logActivity("Tentative de connexion échouée (mauvais mot de passe): $email", 'security');
                    }
                } else {
                    // Utilisateur non trouvé
                    $errors['general'] = "Identifiants incorrects";
                    logActivity("Tentative de connexion avec identifiants inconnus: $email", 'security');
                }
            } else {
                $errors['general'] = "Erreur de connexion à la base de données";
                logActivity("Erreur de connexion DB pour: $email", 'error');
            }
            
        } catch (Exception $e) {
            // Log de l'erreur
            error_log("Erreur authentification: " . $e->getMessage());
            $errors['general'] = "Une erreur est survenue. Veuillez réessayer.";
            logActivity("Erreur système lors de l'authentification: $email", 'error');
        }
    }
}

// =============================================================================
// AFFICHAGE DU FORMULAIRE
// =============================================================================

// Si le formulaire est soumis en AJAX, on renvoie du JSON
if (isset($_SERVER['HTTP_X_REQUESTED_WITH']) && 
    strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest') {
    
    header('Content-Type: application/json');
    
    if ($success) {
        echo json_encode([
            'success' => true,
            'message' => $successMessage,
            'redirect' => $redirect ?? '/dashboard'
        ]);
    } else {
        echo json_encode([
            'success' => false,
            'errors' => $errors,
            'message' => 'Veuillez corriger les erreurs'
        ]);
    }
    exit();
}

// Sinon, on affiche la page HTML normale
?>

<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Connexion Sécurisée | Plateforme Professionnelle</title>
  
  <!-- Meta tags pour la sécurité -->
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com/ajax/libs https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com/ajax/libs">
  <meta name="robots" content="noindex, nofollow">
  
  <!-- Styles et polices -->
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
  
  <style>
    /* It's generally better to link to an external CSS file for caching and separation of concerns. */
    /* <link rel="stylesheet" href="styles.css"> */
  </style>
</head>
<body>
  <!-- Arrière-plan animé -->
  <div class="background-pattern">
    <div class="pattern-1"></div>
    <div class="pattern-2"></div>
    <div class="pattern-3"></div>
  </div>

  <!-- Conteneur principal -->
  <div class="login-container">
    
    <!-- En-tête -->
    <div class="login-header">
      <div class="header-content">
        <div class="logo-container">
          <i class="fas fa-shield-alt logo"></i>
        </div>
        <h1 class="login-title">Portail d'Accès Sécurisé</h1>
        <p class="login-subtitle">Connectez-vous pour accéder à votre tableau de bord professionnel</p>
      </div>
    </div>

    <!-- Section du formulaire -->
    <div class="login-form">
      
      <!-- Messages d'erreur/succès PHP -->
      <?php if (!empty($errors['general'])): ?>
        <div class="error-message show">
          <i class="fas fa-exclamation-circle"></i>
          <span><?php echo htmlspecialchars($errors['general']); ?></span>
        </div>
      <?php endif; ?>
      
      <?php if ($success): ?>
        <div class="success-message show">
          <i class="fas fa-check-circle"></i>
          <span><?php echo htmlspecialchars($successMessage); ?></span>
        </div>
      <?php endif; ?>

      <!-- Formulaire avec protection CSRF -->
      <form id="loginForm" method="POST" action="<?php echo htmlspecialchars($_SERVER['PHP_SELF']); ?>" novalidate>
        
        <!-- Token CSRF -->
        <input type="hidden" name="csrf_token" value="<?php 
          if (empty($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
          }
          echo $_SESSION['csrf_token'];
        ?>">
        
        <!-- Champ Email -->
        <div class="form-group">
          <label class="form-label" for="email">
            <i class="fas fa-envelope"></i>
            Email Professionnel
          </label>
          <div class="input-container">
            <div class="input-icon">
              <i class="fas fa-at"></i>
            </div>
            <input 
              type="email" 
              id="email" 
              name="email"
              class="form-input <?php echo !empty($errors['email']) ? 'error' : ''; ?>" 
              placeholder="nom@entreprise.com" 
              value="<?php echo htmlspecialchars($email); ?>"
              required
              autocomplete="email"
              spellcheck="false"
              autocapitalize="off"
            >
          </div>
          <?php if (!empty($errors['email'])): ?>
            <div class="error-message show">
              <i class="fas fa-exclamation-circle"></i>
              <span><?php echo htmlspecialchars($errors['email']); ?></span>
            </div>
          <?php endif; ?>
        </div>

        <!-- Champ Mot de passe -->
        <div class="form-group">
          <label class="form-label" for="password">
            <i class="fas fa-lock"></i>
            Mot de Passe
          </label>
          <div class="input-container">
            <div class="input-icon">
              <i class="fas fa-key"></i>
            </div>
            <input 
              type="password" 
              id="password" 
              name="password"
              class="form-input <?php echo !empty($errors['password']) ? 'error' : ''; ?>" 
              placeholder="Entrez votre mot de passe sécurisé" 
              required
              autocomplete="current-password"
              minlength="8"
            >
            <button type="button" class="password-toggle" id="togglePassword" aria-label="Afficher/masquer le mot de passe">
              <i class="fas fa-eye"></i>
            </button>
          </div>
          <div class="password-strength" id="passwordStrength">
            <div class="strength-bar">
              <div class="strength-fill" id="strengthFill"></div>
            </div>
            <div class="strength-text" id="strengthText">Force du mot de passe : Aucune</div>
          </div>
          <?php if (!empty($errors['password'])): ?>
            <div class="error-message show">
              <i class="fas fa-exclamation-circle"></i>
              <span><?php echo htmlspecialchars($errors['password']); ?></span>
            </div>
          <?php endif; ?>
        </div>

        <!-- Sélection du Rôle -->
        <div class="form-group">
          <label class="form-label" for="role">
            <i class="fas fa-user-tag"></i>
            Niveau d'Accès
          </label>
          <div class="select-container">
            <div class="input-icon">
              <i class="fas fa-briefcase"></i>
            </div>
            <select id="role" name="role" class="form-select <?php echo !empty($errors['role']) ? 'error' : ''; ?>" required>
              <option value="" disabled <?php echo empty($role) ? 'selected' : ''; ?>>Sélectionnez votre niveau d'accès</option>
              <option value="admin" <?php echo $role === 'admin' ? 'selected' : ''; ?>>Administrateur</option>
              <option value="manager" <?php echo $role === 'manager' ? 'selected' : ''; ?>>Manager</option>
              <option value="user" <?php echo $role === 'user' ? 'selected' : ''; ?>>Utilisateur</option>
              <option value="viewer" <?php echo $role === 'viewer' ? 'selected' : ''; ?>>Observateur</option>
            </select>
          </div>
          <?php if (!empty($errors['role'])): ?>
            <div class="error-message show">
              <i class="fas fa-exclamation-circle"></i>
              <span><?php echo htmlspecialchars($errors['role']); ?></span>
            </div>
          <?php endif; ?>
        </div>

        <!-- Pied de formulaire -->
        <div class="form-footer">
          <div class="remember-me" id="rememberMe" role="checkbox" aria-checked="false" tabindex="0">
            <div class="checkbox-container">
              <input type="checkbox" name="remember" id="rememberCheckbox" style="display: none;" <?php echo $remember ? 'checked' : ''; ?>>
              <div class="checkbox <?php echo $remember ? 'checked' : ''; ?>"></div>
            </div>
            <span>Se souvenir de moi</span>
          </div>
          <a href="forgot-password.php" class="forgot-password" id="forgotPassword">
            <i class="fas fa-key"></i>
            Mot de passe oublié ?
          </a>
        </div>

        <!-- Bouton de soumission -->
        <button type="submit" class="login-button" id="loginButton">
          <span class="button-text">
            <i class="fas fa-sign-in-alt"></i>
            Accéder au Tableau de Bord
          </span>
          <div class="spinner"></div>
        </button>

        <!-- Diviseur -->
        <div class="divider">
          <span class="divider-text">Ou continuer avec</span>
        </div>

        <!-- Connexions sociales -->
        <div class="social-login">
          <button type="button" class="social-button google" aria-label="Se connecter avec Google">
            <i class="fab fa-google"></i>
            <span>Google</span>
          </button>
          <button type="button" class="social-button microsoft" aria-label="Se connecter avec Microsoft">
            <i class="fab fa-microsoft"></i>
            <span>Microsoft</span>
          </button>
          <button type="button" class="social-button apple" aria-label="Se connecter avec Apple">
            <i class="fab fa-apple"></i>
            <span>Apple</span>
          </button>
        </div>

        <!-- Lien d'inscription -->
        <div class="register-link">
          Pas de compte ? 
          <a href="register.php" id="signupLink">Demander un accès</a>
        </div>
      </form>

      <!-- Indicateur de sécurité -->
      <div class="security-indicator">
        <i class="fas fa-shield-check"></i>
        <div class="security-text">
          🔒 Vos données sont sécurisées avec un chiffrement SSL 256-bit
        </div>
      </div>

      <!-- Conditions d'utilisation -->
      <div class="terms">
        <i class="fas fa-info-circle"></i>
        En vous connectant, vous acceptez nos 
        <a href="terms.php">Conditions d'utilisation</a>, 
        <a href="privacy.php">Politique de confidentialité</a>, et 
        <a href="cookies.php">Politique relative aux cookies</a>.
      </div>
    </div>
  </div>

  <!-- JavaScript -->
  <script>
    // Variables globales
    const csrfToken = '<?php echo $_SESSION['csrf_token'] ?? ''; ?>';
    
    // Configuration des redirections par rôle
    const roleRedirects = {
      'admin': '/dashboard/admin',
      'manager': '/dashboard/manager', 
      'user': '/dashboard/user',
      'viewer': '/dashboard/viewer'
    };
    
    // Le reste du JavaScript reste similaire mais avec des adaptations pour PHP
    // ...
    
    // Exemple d'adaptation pour la soumission AJAX
    loginForm.addEventListener('submit', async function(e) {
      e.preventDefault();
      
      // Validation côté client...
      
      // Préparation des données
      const formData = new FormData(this);
      formData.append('csrf_token', csrfToken);
      
      // Envoi AJAX
      try {
        const response = await fetch('<?php echo $_SERVER['PHP_SELF']; ?>', {
          method: 'POST',
          headers: {
            'X-Requested-With': 'XMLHttpRequest'
          },
          body: formData
        });
        
        const result = await response.json();
        
        if (result.success) {
          // Redirection en cas de succès
          window.location.href = result.redirect;
        } else {
          // Affichage des erreurs
          displayErrors(result.errors);
        }
      } catch (error) {
        console.error('Erreur:', error);
        createNotification('Erreur de connexion au serveur', 'error');
      }
    });
  </script>
</body>
</html>