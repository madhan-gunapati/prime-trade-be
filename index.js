import express from 'express'
import {PrismaClient} from "@prisma/client";
import bcrypt from 'bcrypt'
import jwt  from 'jsonwebtoken'
const app = express()
app.use(express.json())

const prismaClient = new PrismaClient();

export const authMiddleware = async (req, res, next) => {
  try {
    const authHeader = req.headers["authorization"];
    if (!authHeader) {
      return res.status(401).json({ error: "Authorization header missing" });
    }

    const token = authHeader.split(" ")[1];
    if (!token) {
      return res.status(401).json({ error: "Token missing" });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET || "supersecretkey");

    const user = await prisma.user.findUnique({
      where: { id: decoded.id },
    });

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    req.user = user; 
    next();
  } catch (err) {
    console.error(err);
    return res.status(401).json({ error: "Invalid or expired token" });
  }
};

app.get('/' , (req, res)=>{
    res.send('Sample Home Route is working Fine')
})

app.post('/create-user' , async(req, res)=>{
const {username, password , email} = req.body
const hashed_password =await bcrypt.hash(password , 4)


const creation_result = await prismaClient.user.create({data:{name:username , email, hashedPassword:hashed_password}})


res.send('received').statusCode(200)
})

app.put('/login' , async(req, res)=>{

    const {email, password} = req.body;
    const user = await prismaClient.user.findUnique({where:{email}})
    if(user===null){
           return res.status(404).send("User not found");
    }
    else{
        const {hashedPassword} = user
        console.log(hashedPassword)
        const result  = await bcrypt.compare(password, hashedPassword)
        if(result){
          
            const token = jwt.sign(
      { email: user.email, id: user.id },
      "supersecretkey",
      { expiresIn: "1h" }
    );

    return res.json({ message: "Login successful", token });
        }
        else{
             return res.status(401).send("Incorrect password");
        }
    
    }
        
    
    

})

app.post("/add-task", authMiddleware, async (req, res) => {
  try {
    const { title, status } = req.body;

    
    const task = await prisma.task.create({
      data: {
        title,
        status,       
        userId: req.user.id, 
      },
    });

    return res.json({ message: "Task created successfully", task });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/fetch-tasks", authMiddleware, async (req, res) => {
  try {
    const tasks = await prisma.task.findMany({
      where: { userId: req.user.id },
      orderBy: { id: "desc" }, 
    });

    return res.json({ tasks });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});



app.delete("/delete-user", authMiddleware,async (req, res) => {
  try {
    const { email } = req.user.email; 

    
    const user = await prisma.user.findUnique({
      where: { email },
    });

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    
    await prisma.user.delete({
      where: { email },
    });

    return res.json({ message: "User deleted successfully" });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Internal server error" });
  }
});


app.listen(3000, ()=>{
    console.log('server is running at port 3000')
})