require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const connectDB = require('./db');

const app = express();
connectDB();

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public'), { etag: false, maxAge: 0 }));

// Routes
app.use('/api/auth',    require('./routes/auth'));
app.use('/api/records', require('./routes/records'));
app.use('/api/verify',  require('./routes/verify'));
app.use('/api/audit',   require('./routes/audit').router);

// Serve login page by default
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));