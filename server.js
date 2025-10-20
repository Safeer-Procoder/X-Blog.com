// app.js
import express from "express";
import bodyParser from "body-parser";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy as LocalStrategy } from "passport-local";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";
import session from "express-session";
import flash from "connect-flash";
import Database from "better-sqlite3";
import path from "path";
import dotenv from "dotenv";

dotenv.config();
const app = express();
const port = process.env.PORT || 4000;
const host = process.env.HOST || "localhost";
const saltRounds = 10;

// ----------------------
// SQLite setup
// ----------------------
const db = new Database(path.join(process.cwd(), "db.sqlite"));

// Create users table
db.prepare(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT,
  email TEXT UNIQUE,
  password TEXT
)
`).run();

// Create posts table
db.prepare(`
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT,
  content TEXT,
  author_id INTEGER,
  created_at TEXT
)
`).run();

// ----------------------
// EJS & bodyParser
// ----------------------
app.set("view engine", "ejs");
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

// ----------------------
// Session & flash
// ----------------------
app.use(session({
  secret: process.env.SESSION_SECRET || "secretkey",
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 }
}));
app.use(flash());

// Make flash messages available in all templates
app.use((req, res, next) => {
  res.locals.messages = req.flash();
  next();
});

// ----------------------
// Passport
// ----------------------
app.use(passport.initialize());
app.use(passport.session());

// ----------------------
// Local Strategy
// ----------------------
passport.use(new LocalStrategy(async (username, password, done) => {
  try {
    const user = db.prepare("SELECT * FROM users WHERE email=?").get(username);
    if (!user) return done(null, false, { message: "User not registered." });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return done(null, false, { message: "Incorrect password." });

    return done(null, user);
  } catch (err) {
    return done(err);
  }
}));

passport.serializeUser((user, cb) => cb(null, user));
passport.deserializeUser((user, cb) => cb(null, user));

// ----------------------
// Google Strategy (optional)
// ----------------------
passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "http://localhost:4000/auth/google/callback"
  },
  async (accessToken, refreshToken, profile, cb) => {
    try {
      const email = profile.emails[0].value;
      let user = db.prepare("SELECT * FROM users WHERE email=?").get(email);

      if (!user) {
        const info = db.prepare("INSERT INTO users (email, password) VALUES (?, ?)").run(email, "google");
        user = { id: info.lastInsertRowid, email };
      }
      cb(null, user);
    } catch (err) {
      cb(err);
    }
  }
));

app.get("/auth/google", passport.authenticate("google", { scope: ["profile", "email"] }));
app.get("/auth/google/callback",
  passport.authenticate("google", {
    successRedirect: "/",
    failureRedirect: "/login",
    failureFlash: true
  })
);

// ----------------------
// ROUTES
// ----------------------
app.get("/", (req, res) => {
  const posts = db.prepare(`
    SELECT posts.*, users.email AS author_email
    FROM posts
    LEFT JOIN users ON posts.author_id = users.id
    ORDER BY posts.id DESC
  `).all();

  res.render("index", { posts, user: req.user });
});

// Login & register pages
app.get("/login", (req, res) => res.render("login"));
app.get("/register", (req, res) => res.render("register"));

// Logout
app.get("/logout", (req, res, next) => {
  req.logout(err => {
    if (err) return next(err);
    res.redirect("/");
  });
});

// Register POST
app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;
  const existing = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (existing) {
    req.flash("error", "User already exists. Please log in.");
    return res.redirect("/login");
  }

  const hash = await bcrypt.hash(password, saltRounds);
  const info = db.prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)").run(username, email, hash);

  req.login({ id: info.lastInsertRowid, username, email }, err => {
    if (err) console.log(err);
    res.redirect("/");
  });
});

// Login POST
app.post("/login",
  passport.authenticate("local", {
    successRedirect: "/",
    failureRedirect: "/login",
    failureFlash: true
  })
);

// ----------------------
// Posts
// ----------------------
app.get("/new", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  res.render("new", { user: req.user });
});

app.post("/new", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const { title, content } = req.body;
  db.prepare("INSERT INTO posts (title, content, author_id, created_at) VALUES (?, ?, ?, ?)").run(
    title, content, req.user.id, new Date().toISOString()
  );
  res.redirect("/");
});

app.get("/edit/:id", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const post = db.prepare("SELECT * FROM posts WHERE id=?").get(req.params.id);
  if (!post || post.author_id !== req.user.id) return res.status(403).send("Access denied");
  res.render("modify", { post, user: req.user });
});

app.post("/edit/:id", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const post = db.prepare("SELECT * FROM posts WHERE id=?").get(req.params.id);
  if (!post || post.author_id !== req.user.id) return res.status(403).send("Access denied");

  db.prepare("UPDATE posts SET title=?, content=? WHERE id=?").run(
    req.body.title, req.body.content, req.params.id
  );
  res.redirect("/");
});

app.get("/delete/:id", (req, res) => {
  if (!req.isAuthenticated()) return res.redirect("/login");
  const post = db.prepare("SELECT * FROM posts WHERE id=?").get(req.params.id);
  if (!post || post.author_id !== req.user.id) return res.status(403).send("Access denied");

  db.prepare("DELETE FROM posts WHERE id=?").run(req.params.id);
  res.redirect("/");
});

// ----------------------
// SERVER START
// ----------------------
app.listen(port, "0.0.0.0", () => console.log(`✅ Server running on port ${port}`));

