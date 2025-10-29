// Import dependencies
const express = require("express");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

// Secret key for signing JWTs
const SECRET_KEY = "roleBasedSecret123";

// Sample users with roles
const users = [
  { username: "adminUser", password: "admin123", role: "admin" },
  { username: "modUser", password: "mod123", role: "moderator" },
  { username: "normalUser", password: "user123", role: "user" },
];

// ====================================
// 🔐 Login Route - Generate Token
// ====================================
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) {
    return res.status(401).json({ message: "Invalid username or password!" });
  }

  // Create a JWT with role included in payload
  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    SECRET_KEY,
    { expiresIn: "1h" }
  );

  res.json({
    message: `Login successful as ${foundUser.role}`,
    token,
  });
});

// ====================================
// 🛡️ Middleware to Verify Token
// ====================================
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token)
    return res.status(403).json({ message: "Access denied! Token missing." });

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(403).json({ message: "Invalid or expired token." });

    req.user = decoded; // Attach user data to request
    next();
  });
}

// ====================================
// 🎯 Middleware to Check Role
// ====================================
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: `Access denied for role: ${req.user.role}` });
    }
    next();
  };
}

// ====================================
// 🔒 Protected Routes (Role-Based)
// ====================================

// Admin-only route
app.get("/admin/dashboard", verifyToken, authorizeRoles("admin"), (req, res) => {
  res.json({
    message: "Welcome Admin! You can manage users and settings.",
    user: req.user.username,
    role: req.user.role,
  });
});

// Moderator route
app.get(
  "/moderator/manage",
  verifyToken,
  authorizeRoles("moderator", "admin"),
  (req, res) => {
    res.json({
      message: "Welcome Moderator! You can manage content and users.",
      user: req.user.username,
      role: req.user.role,
    });
  }
);

// User route
app.get(
  "/user/profile",
  verifyToken,
  authorizeRoles("user", "moderator", "admin"),
  (req, res) => {
    res.json({
      message: "Welcome User! This is your profile data.",
      user: req.user.username,
      role: req.user.role,
    });
  }
);

// ====================================
// 🚀 Start Server
// ====================================
const PORT = 5000;
app.listen(PORT, () => {
  console.log(`✅ RBAC Server running on http://localhost:${PORT}`);
});
