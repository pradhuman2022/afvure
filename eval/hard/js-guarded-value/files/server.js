const express = require("express");
const upload = require("./routes/upload");

const app = express();
app.use(express.json());
app.use("/archives", upload);

app.listen(3000);
