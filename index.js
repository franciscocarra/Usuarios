require('dotenv').config(); // <-- 1. Importar dotenv al inicio
const express = require('express');
const { Pool } = require('pg'); 
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const port = 3000;

// Configuración de Supabase oculta
const pool = new Pool({
    connectionString: process.env.DATABASE_URL, // <-- OCULTO
    ssl: {
        rejectUnauthorized: false 
    }
});

// Claves secretas ocultas
const JWT_SECRET = process.env.JWT_SECRET; // <-- OCULTO
const API_KEY = process.env.API_KEY;       // <-- OCULTO

// Middleware para validar API Key o JWT
async function validarAcceso(req, res, next) {
    const apiKey = req.headers['x-api-key'];
    const authHeader = req.headers['authorization'];

    if (apiKey && apiKey === API_KEY) {
        console.log('Access granted via static API Key.');
        return next();
    }

    if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.split(' ')[1];
        try {
            const decoded = jwt.verify(token, JWT_SECRET);
            req.user = decoded;
            console.log(`Access granted via JWT for user: ${req.user.correo} (${req.user.tipo_persona}).`);
            return next();
        } catch (err) {
            console.error('JWT verification failed:', err.message);
            return res.status(401).json({ error: "Token inválido o expirado." });
        }
    }

    console.log('Access denied: No valid API Key or JWT provided.');
    return res.status(401).json({ error: "API KEY o Token de autenticación requerido." });
}

// 2. Middleware
app.use(express.json());
app.use(cors());

// 3. Endpoints

// Root endpoint
app.get('/', (req, res) => {
    res.status(200).json({ "mensaje": "Hola express 2 - API Ferreteria PostgreSQL" });
});

// Login Endpoint
app.post('/login', async (req, res) => {
    const { correo, contrasena } = req.body;

    if (!correo || !contrasena) {
        return res.status(400).json({ error: 'Correo y contraseña son requeridos.' });
    }

    try {
        // Postgres usa $1, $2 en lugar de :correo
        const result = await pool.query(
            `SELECT rut, nombre, correo, contraseña, tipo_persona FROM core_persona WHERE correo = $1`,
            [correo]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Credenciales inválidas.' });
        }

        // Postgres devuelve objetos con nombre, no arreglos numéricos
        const user = result.rows[0];

        const isMatch = await bcrypt.compare(contrasena, user.contraseña);

        if (!isMatch) {
            return res.status(401).json({ error: 'Credenciales inválidas.' });
        }

        const token = jwt.sign(
            { rut: user.rut, nombre: user.nombre, correo: user.correo, tipo_persona: user.tipo_persona }, 
            JWT_SECRET,
            { expiresIn: '1h' } 
        );

        res.status(200).json({ 
            mensaje: 'Inicio de sesión exitoso.', 
            token: token, 
            user: { rut: user.rut, nombre: user.nombre, correo: user.correo, tipo_persona: user.tipo_persona } 
        });

    } catch (ex) {
        console.error('Error during login:', ex);
        res.status(500).json({ error: ex.message });
    }
});


// Obtener todas las personas
app.get('/personas', validarAcceso, async (req, res) => {
    try {
        const result = await pool.query("SELECT * FROM core_persona");
        res.json(result.rows);
    } catch (ex) {
        res.status(500).json({ error: ex.message });
    }
});

// Obtener persona por RUT
app.get('/personas/:rut', validarAcceso, async (req, res) => {
    const rut = req.params.rut; 
    try {
        const result = await pool.query(
            "SELECT * FROM core_persona WHERE rut = $1",
            [rut]
        );

        if (result.rows.length === 0) {
            res.status(404).json({ mensaje: "Persona no encontrada" });
        } else {
            res.json(result.rows[0]);
        }
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Crear persona
app.post('/personas', validarAcceso, async (req, res) => {
    const { rut, nombre, appaterno, apmaterno, correo, contrasena, genero, fec_nac, telefono, direccion, tipo_persona } = req.body;

    if (!contrasena) { 
        return res.status(400).json({ error: 'La contraseña es requerida para crear una persona.' });
    }

    try {
        const hashedContrasena = await bcrypt.hash(contrasena, 10); 

        // En Postgres usamos variables posicionales $1, $2, etc.
        const sql = `INSERT INTO core_persona
                     (rut, nombre, appaterno, apmaterno, correo, contraseña, genero, fec_nac, telefono, direccion, tipo_persona)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`;
                     
        const valores = [rut, nombre, appaterno, apmaterno, correo, hashedContrasena, genero, fec_nac, telefono, direccion, tipo_persona];

        await pool.query(sql, valores);

        res.status(201).json({ mensaje: "Persona Creada con éxito." });
    } catch (error) {
        console.error('Error creating persona:', error);
        res.status(500).json({ error: error.message });
    }
});

app.post('/verificar-correo', async (req, res) => {
    // Recibimos 'email' desde el fetch de tu frontend
    const { email } = req.body; 

    try {
        // Hacemos la consulta usando pool.query (PostgreSQL) 
        // Buscamos en tu tabla core_persona por la columna correo
        const result = await pool.query(
            "SELECT * FROM core_persona WHERE correo = $1",
            [email]
        );

        if (result.rows.length > 0) {
            // El correo SÍ está en la base de datos
            res.status(200).json({ mensaje: "Correo encontrado" });
        } else {
            // El correo NO existe
            res.status(404).json({ error: "Correo no encontrado" });
        }
    } catch (error) {
        console.error('Error al verificar correo:', error);
        res.status(500).json({ error: "Error en el servidor" });
    }
});

// Actualizar persona entera (PUT)
app.put('/personas/:rut', validarAcceso, async (req, res) => {
    const rut = req.params.rut;
    const { nombre, appaterno, apmaterno, correo, contrasena, genero, fec_nac, telefono, direccion, tipo_persona } = req.body;

    try {
        let hashedContrasena = null;
        if (contrasena) { 
            hashedContrasena = await bcrypt.hash(contrasena, 10); 
        }

        const sql = `UPDATE persona
                     SET nombre = $1, appaterno = $2, apmaterno = $3, correo = $4,
                         contraseña = COALESCE($5, contraseña),
                         genero = $6, fec_nac = $7, telefono = $8,
                         direccion = $9, tipo_persona = $10
                     WHERE rut = $11`;

        const valores = [nombre, appaterno, apmaterno, correo, hashedContrasena, genero, fec_nac, telefono, direccion, tipo_persona, rut];

        const result = await pool.query(sql, valores);

        // En Postgres usamos rowCount en vez de rowsAffected
        if (result.rowCount === 0) {
            res.status(404).json({ mensaje: "Persona no encontrada" });
        } else {
            res.json({ mensaje: "Usuario actualizado con éxito" });
        }
    } catch (error) {
        console.error('Error updating persona:', error);
        res.status(500).json({ error: error.message });
    }
});

// Eliminar persona
app.delete('/personas/:rut', validarAcceso, async (req, res) => {
    const rut = req.params.rut;
    try {
        const result = await pool.query(`DELETE FROM persona WHERE rut = $1`, [rut]);
        
        if (result.rowCount === 0) {
            res.status(404).json({ mensaje: "Usuario no encontrado" });
        } else {
            res.json({ mensaje: "Usuario eliminado" });
        }
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Actualizar persona parcialmente (PATCH)
app.patch('/personas/:rut', validarAcceso, async (req, res) => {
    const rut = req.params.rut;
    const { nombre, appaterno, apmaterno, correo, contrasena, genero, fec_nac, telefono, direccion, tipo_persona } = req.body;
    
    try {
        let campos = [];
        let valores = [];
        let contador = 1; // Contador dinámico para los $1, $2, $3...

        if (nombre !== undefined) { campos.push(`nombre = $${contador++}`); valores.push(nombre); }
        if (appaterno !== undefined) { campos.push(`appaterno = $${contador++}`); valores.push(appaterno); }
        if (apmaterno !== undefined) { campos.push(`apmaterno = $${contador++}`); valores.push(apmaterno); }
        if (correo !== undefined) { campos.push(`correo = $${contador++}`); valores.push(correo); }
        
        if (contrasena !== undefined) { 
            const hashedContrasena = await bcrypt.hash(contrasena, 10); 
            campos.push(`contraseña = $${contador++}`); 
            valores.push(hashedContrasena); 
        }
        
        if (genero !== undefined) { campos.push(`genero = $${contador++}`); valores.push(genero); }
        if (fec_nac !== undefined) { campos.push(`fec_nac = $${contador++}`); valores.push(fec_nac); }
        if (telefono !== undefined) { campos.push(`telefono = $${contador++}`); valores.push(telefono); }
        if (direccion !== undefined) { campos.push(`direccion = $${contador++}`); valores.push(direccion); }
        if (tipo_persona !== undefined) { campos.push(`tipo_persona = $${contador++}`); valores.push(tipo_persona); }

        if (campos.length === 0) {
            return res.status(400).json({ mensaje: 'No se enviaron campos para actualizar' });
        }

        // Agregamos el rut al final de los valores
        valores.push(rut);
        
        const sql = `UPDATE persona SET ${campos.join(', ')} WHERE rut = $${contador}`;
        const result = await pool.query(sql, valores);

        if (result.rowCount === 0) {
            res.status(404).json({ mensaje: "El usuario no existe" });
        } else {
            res.json({ mensaje: "El usuario se actualizo parcialmente" });
        }
    } catch (error) {
        console.error('Error patching persona:', error);
        res.status(500).json({ error: error.message });
    }
});

app.listen(port, () => {
    console.log(`API escuchando en puerto ${port}`);
});