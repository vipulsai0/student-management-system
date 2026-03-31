require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(cors());

/* ================= REGISTER ================= */
app.post("/register", async (req, res) => {
  const { name, email, password, branch } = req.body;

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const studentId = "STU" + Math.floor(Math.random() * 10000);

    db.query(
      "INSERT INTO students (name, email, password, student_id, branch) VALUES (?, ?, ?, ?, ?)",
      [name, email, hashedPassword, studentId, branch],
      (err) => {
        if (err) return res.send(err);
        res.send("Registered. Wait for admin approval.");
      }
    );
  } catch (err) {
    res.send(err);
  }
});

/* ================= LOGIN ================= */
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM students WHERE email = ?", [email], async (err, results) => {
    if (results.length === 0) return res.send("User not found");

    const user = results[0];

    if (!user.approved) return res.send("Not approved yet");

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.send("Wrong password");

    db.query("INSERT INTO login_logs (student_id) VALUES (?)", [user.id]);

    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET);

    res.send({ message: "Login successful", token });
  });
});

/* ================= ADMIN LOGIN ================= */
app.post("/admin/login", (req, res) => {
  const { username, password } = req.body;

  db.query("SELECT * FROM admins WHERE username = ?", [username], async (err, result) => {
    if (result.length === 0) return res.send("Admin not found");

    const match = await bcrypt.compare(password, result[0].password);
    if (!match) return res.send("Wrong password");

    res.send("Admin login success");
  });
});

/* ================= APPROVE ================= */
app.post("/approve/:id", (req, res) => {
  const id = req.params.id;

  db.query("UPDATE students SET approved = TRUE WHERE id = ?", [id], (err) => {
    if (err) return res.send(err);
    res.send("Student approved");
  });
});

/* ================= DELETE ================= */
app.delete("/delete/:id", (req, res) => {
  const id = req.params.id;

  db.query("DELETE FROM students WHERE id = ?", [id], (err) => {
    if (err) return res.send(err);
    res.send("Student deleted");
  });
});

/* ================= GET STUDENTS ================= */
app.get("/students", (req, res) => {
  db.query("SELECT * FROM students", (err, result) => {
    if (err) return res.send(err);
    res.json(result);
  });
});

/* ================= STATS ================= */
app.get("/stats", (req, res) => {
  db.query("SELECT COUNT(*) AS totalStudents FROM students", (err, result) => {
    const totalStudents = result[0].totalStudents;

    db.query("SELECT COUNT(DISTINCT branch) AS totalBranches FROM students", (err2, result2) => {
      res.send({
        totalStudents,
        totalBranches: result2[0].totalBranches
      });
    });
  });
});

app.listen(3000, () => console.log("Server running on port 3000"));