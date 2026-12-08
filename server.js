const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");

const app = express();

app.use(express.json()); //Middleware

const startsServer = async () => {
    try {
        await mongoose.connect(process.env.SESSION_SECRET);
        console.log("MongoDB connected");

        app.listen(3000, () => {
            console.log("Server runing on port 3000")
        });
    } catch (error) {
        console.error("Database connection failed,", error.message);
        process.exit(1);
    };
};

const userSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        unique: true
    },

    passwordHash: {
        type: String,
        required: true
    }
});

const User = mongoose.model("User", userSchema);

app.use(             //Middleware
    session({
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            secure: false,
            sameSite: "lax",
            maxAge: 1000*60*60
        }
    })
);

const isAuthenticated = (req, res, next) => {   //Middleware
    if (!req.session.userId) {
        return res.status(401).json({
            message: "Please login first."
        });
    };
    next();
}; 

app.post("/register", async (req, res) => {
    try {
        const { username, password} = req.body;

        if(typeof username !== "string" ||
            !username.trim() ||
            typeof password !== "string" ||
            password.length < 8
 
        ) { 
            return res.status(400).json({
                message: "Invailid username or password"
            });
        };

        const normalizedUsername = username.trim().toLowerCase();

        const existingUser = await User.findOne({  // database side edge case
            username: normalizedUsername
        });

        if (existingUser) {
            return res.status(409).json({
                message: "User name already taken"
            });
        };

        const hashedPassword = await bcrypt.hash(password, 12);

        const newUser = await User.create({
            username: normalizedUsername,
            passwordHash: hashedPassword,
        });

        res.status(201).json({
            message: "Account created succesfully",
            userID: newUser._id
        });

    } catch (error) {
        if (err.code === 11000) {
            return res.status(409).json({
                message: "Username already exists"
            });
        };

        console.error(err);
        res.status(500).json({
            message: "Internal server error"
        });
    };
});

app.post("/login", async (req,res) => {
    
    try {
        const { username, password } = req.body ?? {};

        if(typeof username === !String ||
            !username.trim() ||
            typeof password === !String ||
            !password 
        ) {
            return res.status(400).json({
                message: "Invaild Input"
            });
        };

        const user = await User.findOne({
            username: username.trim().toLowerCase()
        });

        if (!user) {
            return res.status(401).json({
                message: "Invalid username"
            });
        }

        const userExists = await bcrypt.compare(
            password,
            user.passwordHash
        );

        if(!userExists) {
            return res.status(401).json({
                message: "Invalid password"
            });
        };

        req.session.regenerate((err) =>{
            if (err) {
                return res.status(500).json({
                    message: "Session creation failed"
                });
            };

            req.session.userId = user._id.toString();

            req.session.save((err) => {
                if(err) {
                    return res.status(500).json({
                        message: "Session saving failed"
                    });
                };

                return res.json({
                    message:"Login succesfull"
                });
            });
        });
    } catch (error) {
        console.log(error);
        return res.status(500).json({
            message: "Internal server error"
        });
    };
});

app.get("/profile", isAuthenticated, async (req, res) => {
    try {
        const userId = req.session.userId;

        const user = await User.findById(userId)
            .select("username");
        
        if(!user) {
            return res.status(401).json({
                message: "User account not found"
            });
        };

        return res.json({
            message: "welcome to your profile",
            user: {
                userId: user._id,
                username: user.username
            }
        });
    } catch (error) {
        console.log(error);
        return res.status(500).json({
            message: "Internal server error"
        })
    }
});

app.post("/logout", (req, res)=> {
    req.session.destroy((err) => {
        if(err) {
            return res.status(500).json({
                message: "Error while logout."
            });
        };
    });

    res.clearCookie("connect.sid", {
        path: "/"
    });
    
    res.json({
        message: "Logout Succesfull."
    });
});

startsServer();


