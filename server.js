require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const path = require("path");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));

// mngodb connection
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

// User Schema
const userSchema = new mongoose.Schema({
  username: String,
  password: String,
});

const User = mongoose.model("User", userSchema);

// Signup Route
app.post("/signup", (req, res) => {
  const saltRounds = parseInt(process.env.SALT);

  bcrypt.hash(req.body.password, saltRounds, (err, hash) => {
    if (err) {
      console.log(err);
      return res.status(500).send("Error hashing password");
    }

    const userDoc = {
      username: req.body.username,
      password: hash,
    };

    const user = new User(userDoc);

    user.save((err) => {
      if (err) {
        console.log(err);
        return res.status(500).send("Error saving user");
      }

      res.redirect("/");
    });
  });
});

// Login Route
app.post("/login", async (req, res) => {
  try {
    const userObj = await User.findOne({ username: req.body.username });
    if (!userObj) return res.status(403).send("User not found");

    bcrypt.compare(req.body.password, userObj.password, (err, result) => {
      if (err) {
        console.log(err);
        return res.status(500).send("Error checking password");
      }

      if (result) {
        //passwords match
        res.redirect(`/dashboard/${userObj.username}`);
      } else {
        //passwords don't match
        res.status(403).send("Access denied");
      }
    });
  } catch (err) {
    console.log(err);
    res.status(500).send("Login error");
  }
});

// Dashboard Route
app.get("/dashboard/:username", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "dashboard.html"));
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
