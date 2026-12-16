
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const dotenv = require('dotenv');

dotenv.config();

const { db, testDatabase } = require('./db');

const app = express();

const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    throw new Error('JWT_SECRET mungon në skedarin .env!');
}

// ==========================================
// MIDDLEWARE
// ==========================================

app.use(cors({
    origin: [
        'http://localhost:5173',
        'http://127.0.0.1:5173',
        'https://dijaime.nubug.org'
    ],
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '2mb' }));

// ==========================================
// FUNKSIONET NDIHMËSE
// ==========================================

const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validatePassword(password) {
    return (
        typeof password === 'string' &&
        password.length >= 8 &&
        /[A-Z]/.test(password) &&
        /[0-9]/.test(password)
    );
}

async function generateUniqueCode(table, prefix) {

    const allowedTables = [
        'profesoret',
        'studentet',
        'testet'
    ];

    if (!allowedTables.includes(table)) {
        throw new Error('Tabela nuk është valide!');
    }

    let code;
    let exists = true;

    while (exists) {

        const randomPart = crypto.randomBytes(4)
            .toString('hex')
            .toUpperCase();

        code = `${prefix}-${randomPart}`;

        const [rows] = await db.execute(
            `SELECT id FROM ${table}
             WHERE ${table === 'testet' ? 'KodiProvimit' : 'KodiRegjistrimit'} = ?
             LIMIT 1`,
            [code]
        );

        exists = rows.length > 0;
    }

    return code;
}

// ==========================================
// JWT - KONTROLLI I IDENTITETIT
// ==========================================

function verifyToken(req, res, next) {

    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            success: false,
            message: 'Ju duhet të kyçeni për të vazhduar!'
        });
    }

    const token = authHeader.split(' ')[1];

    try {

        const decoded = jwt.verify(token, JWT_SECRET);

        req.user = decoded;

        next();

    } catch (error) {

        return res.status(401).json({
            success: false,
            message: 'Sesioni ka skaduar. Ju lutem kyçuni përsëri!'
        });
    }
}

function onlyProfessor(req, res, next) {

    if (req.user.role !== 'profesor') {
        return res.status(403).json({
            success: false,
            message: 'Vetëm profesorët mund ta kryejnë këtë veprim!'
        });
    }

    next();
}

// ==========================================
// TESTIMI I SERVERIT
// ==========================================

app.get('/', (req, res) => {
    res.json({
        success: true,
        message: 'DijaIme Backend is running!'
    });
});

// ==========================================
// TESTIMI I MYSQL DATABASE
// ==========================================

app.get('/api/database-status', async (req, res) => {
    try {
        const [rows] = await db.execute(`
            SELECT
                DATABASE() AS database_name,
                NOW() AS server_time,
                VERSION() AS mysql_version
        `);

        return res.status(200).json({
            success: true,
            databaseConnected: true,
            message: 'MySQL Database është lidhur me sukses!',
            database: rows[0].database_name,
            mysqlVersion: rows[0].mysql_version,
            serverTime: rows[0].server_time
        });

    } catch (error) {
        console.error('Database status error:', error);

        return res.status(500).json({
            success: false,
            databaseConnected: false,
            message: 'MySQL Database nuk është lidhur!',
            error: error.message
        });
    }
});

// ==========================================
// REGJISTRIMI I PROFESORIT
// ==========================================

app.post('/api/profesoret/register', async (req, res) => {

    try {

        const { Emri, Mbiemri, Emaili, Fjalkalimi } = req.body;

        if (
            !Emri?.trim() ||
            !Mbiemri?.trim() ||
            !Emaili?.trim() ||
            !Fjalkalimi
        ) {
            return res.status(400).json({
                success: false,
                message: 'Ju lutem plotësoni të gjitha fushat!'
            });
        }

        const email = Emaili.trim().toLowerCase();

        if (!emailRegex.test(email)) {
            return res.status(400).json({
                success: false,
                message: 'Emaili nuk është valid!'
            });
        }

        if (!validatePassword(Fjalkalimi)) {
            return res.status(400).json({
                success: false,
                message: 'Fjalëkalimi duhet të ketë së paku 8 karaktere, një shkronjë të madhe dhe një numër!'
            });
        }

        const [existing] = await db.execute(
            'SELECT id FROM profesoret WHERE Emaili = ? LIMIT 1',
            [email]
        );

        if (existing.length > 0) {
            return res.status(409).json({
                success: false,
                message: 'Ky email është regjistruar më parë si profesor!'
            });
        }

        const hashedPassword = await bcrypt.hash(Fjalkalimi, 12);

        const code = await generateUniqueCode('profesoret', 'PRO');

        const [result] = await db.execute(
            `INSERT INTO profesoret
            (Emri, Mbiemri, Emaili, Fjalkalimi, KodiRegjistrimit)
            VALUES (?, ?, ?, ?, ?)`,
            [
                Emri.trim(),
                Mbiemri.trim(),
                email,
                hashedPassword,
                code
            ]
        );

        return res.status(201).json({
            success: true,
            message: 'Regjistrimi i profesorit u krye me sukses!',
            professorId: result.insertId,
            role: 'profesor',
            professorCode: code
        });

    } catch (error) {

        console.error('Professor registration error:', error);

        return res.status(500).json({
            success: false,
            message: 'Ndodhi një gabim gjatë regjistrimit të profesorit!'
        });
    }
});

// ==========================================
// REGJISTRIMI I STUDENTIT
// ==========================================

app.post('/api/studentat/register', async (req, res) => {

    try {

        const { Emri, Mbiemri, Emaili, Fjalkalimi } = req.body;

        if (
            !Emri?.trim() ||
            !Mbiemri?.trim() ||
            !Emaili?.trim() ||
            !Fjalkalimi
        ) {
            return res.status(400).json({
                success: false,
                message: 'Ju lutem plotësoni të gjitha fushat!'
            });
        }

        const email = Emaili.trim().toLowerCase();

        if (!emailRegex.test(email)) {
            return res.status(400).json({
                success: false,
                message: 'Emaili nuk është valid!'
            });
        }

        if (!validatePassword(Fjalkalimi)) {
            return res.status(400).json({
                success: false,
                message: 'Fjalëkalimi duhet të ketë së paku 8 karaktere, një shkronjë të madhe dhe një numër!'
            });
        }

        const [existing] = await db.execute(
            'SELECT id FROM studentet WHERE Emaili = ? LIMIT 1',
            [email]
        );

        if (existing.length > 0) {
            return res.status(409).json({
                success: false,
                message: 'Ky email është regjistruar më parë si student!'
            });
        }

        const hashedPassword = await bcrypt.hash(Fjalkalimi, 12);

        const code = await generateUniqueCode('studentet', 'NXE');

        const [result] = await db.execute(
            `INSERT INTO studentet
            (Emri, Mbiemri, Emaili, Fjalkalimi, KodiRegjistrimit)
            VALUES (?, ?, ?, ?, ?)`,
            [
                Emri.trim(),
                Mbiemri.trim(),
                email,
                hashedPassword,
                code
            ]
        );

        return res.status(201).json({
            success: true,
            message: 'Regjistrimi i studentit u krye me sukses!',
            studentId: result.insertId,
            role: 'student',
            studentCode: code
        });

    } catch (error) {

        console.error('Student registration error:', error);

        return res.status(500).json({
            success: false,
            message: 'Ndodhi një gabim gjatë regjistrimit të studentit!'
        });
    }
});

// ==========================================
// LOGIN - PROFESOR DHE STUDENT
// ==========================================

app.post('/api/auth/login', async (req, res) => {

    try {

        const { Emaili, Fjalkalimi, KodiRegjistrimit } = req.body;

        if (
            !Emaili?.trim() ||
            !Fjalkalimi ||
            !KodiRegjistrimit?.trim()
        ) {
            return res.status(400).json({
                success: false,
                message: 'Ju lutem plotësoni emailin, fjalëkalimin dhe kodin!'
            });
        }

        const email = Emaili.trim().toLowerCase();
        const code = KodiRegjistrimit.trim().toUpperCase();

        let user;
        let role;

        if (code.startsWith('PRO-')) {

            const [rows] = await db.execute(
                `SELECT id, Emri, Mbiemri, Emaili,
                 Fjalkalimi, KodiRegjistrimit
                 FROM profesoret
                 WHERE Emaili = ? AND KodiRegjistrimit = ?
                 LIMIT 1`,
                [email, code]
            );

            if (!rows.length) {
                return res.status(401).json({
                    success: false,
                    message: 'Emaili, fjalëkalimi ose kodi është gabim!'
                });
            }

            user = rows[0];
            role = 'profesor';

        } else if (code.startsWith('NXE-')) {

            const [rows] = await db.execute(
                `SELECT id, Emri, Mbiemri, Emaili,
                 Fjalkalimi, KodiRegjistrimit
                 FROM studentet
                 WHERE Emaili = ? AND KodiRegjistrimit = ?
                 LIMIT 1`,
                [email, code]
            );

            if (!rows.length) {
                return res.status(401).json({
                    success: false,
                    message: 'Emaili, fjalëkalimi ose kodi është gabim!'
                });
            }

            user = rows[0];
            role = 'student';

        } else {

            return res.status(401).json({
                success: false,
                message: 'Kodi personal nuk është valid!'
            });
        }

        const passwordMatch = await bcrypt.compare(
            Fjalkalimi,
            user.Fjalkalimi
        );

        if (!passwordMatch) {
            return res.status(401).json({
                success: false,
                message: 'Emaili, fjalëkalimi ose kodi është gabim!'
            });
        }

        const token = jwt.sign(
            {
                id: user.id,
                role: role
            },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        return res.status(200).json({
            success: true,
            message: 'Kyçja u krye me sukses!',
            token,
            role,
            user: {
                id: user.id,
                Emri: user.Emri,
                Mbiemri: user.Mbiemri,
                Emaili: user.Emaili,
                KodiRegjistrimit: user.KodiRegjistrimit
            }
        });

    } catch (error) {

        console.error('Login error:', error);

        return res.status(500).json({
            success: false,
            message: 'Ndodhi një gabim gjatë kyçjes!'
        });
    }
});

// ==========================================
// KRIJIMI I TESTIT
// ==========================================

app.post(
    '/api/testet',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const {
                Titulli,
                Pershkrimi,
                Kohezgjatja
            } = req.body;

            if (!Titulli?.trim() || !Pershkrimi?.trim()) {
                return res.status(400).json({
                    success: false,
                    message: 'Plotësoni titullin dhe përshkrimin e testit!'
                });
            }

            const duration = Number(Kohezgjatja);

            if (
                !Number.isInteger(duration) ||
                duration < 1 ||
                duration > 300
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Kohëzgjatja duhet të jetë nga 1 deri në 300 minuta!'
                });
            }

            const code = await generateUniqueCode('testet', 'PRV');

            const [result] = await db.execute(
                `INSERT INTO testet
                (KodiProvimit, profesor_id, Titulli, Pershkrimi, Kohezgjatja)
                VALUES (?, ?, ?, ?, ?)`,
                [
                    code,
                    req.user.id,
                    Titulli.trim(),
                    Pershkrimi.trim(),
                    duration
                ]
            );

            return res.status(201).json({
                success: true,
                message: 'Testi u krijua me sukses!',
                test: {
                    id: result.insertId,
                    KodiProvimit: code,
                    profesor_id: req.user.id,
                    Titulli: Titulli.trim(),
                    Pershkrimi: Pershkrimi.trim(),
                    Kohezgjatja: duration,
                    totalPyetje: 0
                }
            });

        } catch (error) {

            console.error('Create test error:', error);

            return res.status(500).json({
                success: false,
                message: 'Ndodhi një gabim gjatë krijimit të testit!'
            });
        }
    }
);

// ==========================================
// MERR TESTET E PROFESORIT
// ==========================================

app.get(
    '/api/testet/my',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const [tests] = await db.execute(
                `SELECT
                    t.id,
                    t.KodiProvimit,
                    t.Titulli,
                    t.Pershkrimi,
                    t.Kohezgjatja,
                    t.created_at,
                    COUNT(p.id) AS totalPyetje
                 FROM testet t
                 LEFT JOIN pyetjet p ON p.provim_id = t.id
                 WHERE t.profesor_id = ?
                 GROUP BY
                    t.id,
                    t.KodiProvimit,
                    t.Titulli,
                    t.Pershkrimi,
                    t.Kohezgjatja,
                    t.created_at
                 ORDER BY t.id DESC`,
                [req.user.id]
            );

            return res.json({
                success: true,
                tests
            });

        } catch (error) {

            console.error('Get tests error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të merren testet!'
            });
        }
    }
);

// ==========================================
// SHTIMI I PYETJES NË TEST
// ==========================================

app.post(
    '/api/testet/:id/pyetjet',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const testId = Number(req.params.id);

            if (!Number.isInteger(testId) || testId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: 'ID e testit nuk është valide!'
                });
            }

            const [tests] = await db.execute(
                `SELECT id FROM testet
                 WHERE id = ? AND profesor_id = ?
                 LIMIT 1`,
                [testId, req.user.id]
            );

            if (!tests.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Testi nuk u gjet ose nuk ju takon juve!'
                });
            }

            const {
                Pyetja,
                AlternativaA,
                AlternativaB,
                AlternativaC,
                AlternativaD,
                PergjigjjaSakt,
                Piket
            } = req.body;

            if (
                !Pyetja?.trim() ||
                !AlternativaA?.trim() ||
                !AlternativaB?.trim() ||
                !AlternativaC?.trim() ||
                !AlternativaD?.trim()
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Plotësoni pyetjen dhe të gjitha alternativat!'
                });
            }

            const correct = String(PergjigjjaSakt || '').toUpperCase();
            const points = Number(Piket);

            if (!['A', 'B', 'C', 'D'].includes(correct)) {
                return res.status(400).json({
                    success: false,
                    message: 'Zgjidhni përgjigjen e saktë!'
                });
            }

            if (!Number.isInteger(points) || points < 1 || points > 100) {
                return res.status(400).json({
                    success: false,
                    message: 'Pikët duhet të jenë nga 1 deri në 100!'
                });
            }

            const [result] = await db.execute(
                `INSERT INTO pyetjet
                (
                    provim_id,
                    Pyetja,
                    AlternativaA,
                    AlternativaB,
                    AlternativaC,
                    AlternativaD,
                    PergjigjjaSakt,
                    Piket
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    testId,
                    Pyetja.trim(),
                    AlternativaA.trim(),
                    AlternativaB.trim(),
                    AlternativaC.trim(),
                    AlternativaD.trim(),
                    correct,
                    String(points)
                ]
            );

            return res.status(201).json({
                success: true,
                message: 'Pyetja u shtua me sukses!',
                question: {
                    id: result.insertId,
                    provim_id: testId,
                    Pyetja: Pyetja.trim(),
                    AlternativaA: AlternativaA.trim(),
                    AlternativaB: AlternativaB.trim(),
                    AlternativaC: AlternativaC.trim(),
                    AlternativaD: AlternativaD.trim(),
                    PergjigjjaSakt: correct,
                    Piket: points
                }
            });

        } catch (error) {

            console.error('Add question error:', error);

            return res.status(500).json({
                success: false,
                message: 'Ndodhi një gabim gjatë shtimit të pyetjes!'
            });
        }
    }
);

// ==========================================
// MERR PYETJET E NJË TESTI (VETËM PROFESORI)
// ==========================================

app.get(
    '/api/testet/:id/pyetjet',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const testId = Number(req.params.id);

            const [tests] = await db.execute(
                `SELECT id FROM testet
                 WHERE id = ? AND profesor_id = ?
                 LIMIT 1`,
                [testId, req.user.id]
            );

            if (!tests.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Testi nuk u gjet!'
                });
            }

            const [questions] = await db.execute(
                `SELECT * FROM pyetjet
                 WHERE provim_id = ?
                 ORDER BY id ASC`,
                [testId]
            );

            return res.json({
                success: true,
                questions
            });

        } catch (error) {

            console.error('Get questions error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të merren pyetjet!'
            });
        }
    }
);

// ==========================================
// FSHIRJA E PYETJES
// ==========================================

app.delete(
    '/api/pyetjet/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const questionId = Number(req.params.id);

            const [result] = await db.execute(
                `DELETE p FROM pyetjet p
                 INNER JOIN testet t ON t.id = p.provim_id
                 WHERE p.id = ? AND t.profesor_id = ?`,
                [questionId, req.user.id]
            );

            if (!result.affectedRows) {
                return res.status(404).json({
                    success: false,
                    message: 'Pyetja nuk u gjet!'
                });
            }

            return res.json({
                success: true,
                message: 'Pyetja u fshi me sukses!'
            });

        } catch (error) {

            console.error('Delete question error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të fshihet pyetja!'
            });
        }
    }
);

// ==========================================
// FSHIRJA E TESTIT
// ==========================================

app.delete(
    '/api/testet/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {

        try {

            const testId = Number(req.params.id);

            const [result] = await db.execute(
                `DELETE FROM testet
                 WHERE id = ? AND profesor_id = ?`,
                [testId, req.user.id]
            );

            if (!result.affectedRows) {
                return res.status(404).json({
                    success: false,
                    message: 'Testi nuk u gjet!'
                });
            }

            return res.json({
                success: true,
                message: 'Testi dhe pyetjet e tij u fshinë me sukses!'
            });

        } catch (error) {

            console.error('Delete test error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të fshihet testi!'
            });
        }
    }
);


 // ==========================================
 // NXENESI - GJETJA E TESTIT ME KOD
 // ==========================================

app.get(
    '/api/student/test/:code',
    verifyToken,
    onlyStudent,
    async (req, res) => {

        try {

            const code = String(req.params.code || '')
                .trim()
                .toUpperCase();

            if (!code) {
                return res.status(400).json({
                    success: false,
                    message: 'Shkruani kodin e provimit!'
                });
            }

            // Gjej testin
            const [tests] = await db.execute(
                `SELECT
                    id,
                    KodiProvimit,
                    Titulli,
                    Pershkrimi,
                    Kohezgjatja
                 FROM testet
                 WHERE KodiProvimit = ?
                 LIMIT 1`,
                [code]
            );

            if (!tests.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Nuk u gjet asnjë test me këtë kod!'
                });
            }

            const test = tests[0];

            // Merr pyetjet pa pergjigjet e sakta
            const [questions] = await db.execute(
                `SELECT
                    id,
                    provim_id,
                    Pyetja,
                    AlternativaA,
                    AlternativaB,
                    AlternativaC,
                    AlternativaD,
                    Piket
                 FROM pyetjet
                 WHERE provim_id = ?
                 ORDER BY id ASC`,
                [test.id]
            );

            if (!questions.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Ky test ende nuk ka pyetje!'
                });
            }

            return res.json({
                success: true,
                test,
                questions
            });

        } catch (error) {

            console.error('Student get test error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të merret testi!'
            });
        }
    }
);


// ==========================================
// NXENESI - PERFUNDIMI DHE VLERESIMI I TESTIT
// ==========================================

app.post(
    '/api/student/test/:code/submit',
    verifyToken,
    onlyStudent,
    async (req, res) => {

        try {

            const code = String(req.params.code || '')
                .trim()
                .toUpperCase();

            const answers = req.body.answers;

            if (
                !answers ||
                typeof answers !== 'object' ||
                Array.isArray(answers)
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Përgjigjet nuk janë valide!'
                });
            }

            // Gjej testin
            const [tests] = await db.execute(
                `SELECT id, Titulli, Pershkrimi
                 FROM testet
                 WHERE KodiProvimit = ?
                 LIMIT 1`,
                [code]
            );

            if (!tests.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Testi nuk u gjet!'
                });
            }

            const test = tests[0];

            // Merr pyetjet dhe pergjigjet e sakta
            const [questions] = await db.execute(
                `SELECT
                    id,
                    Pyetja,
                    AlternativaA,
                    AlternativaB,
                    AlternativaC,
                    AlternativaD,
                    PergjigjjaSakt,
                    Piket
                 FROM pyetjet
                 WHERE provim_id = ?
                 ORDER BY id ASC`,
                [test.id]
            );

            if (!questions.length) {
                return res.status(400).json({
                    success: false,
                    message: 'Testi nuk ka pyetje!'
                });
            }

            let sakta = 0;
            let piketFituara = 0;
            let piketTotale = 0;

            const review = questions.map((question, index) => {

                const studentAnswer = String(
                    answers[String(question.id)] || ''
                ).toUpperCase();

                const correctAnswer = String(
                    question.PergjigjjaSakt
                ).toUpperCase();

                const points = Number(question.Piket);

                const isCorrect = studentAnswer === correctAnswer;

                piketTotale += points;

                if (isCorrect) {
                    sakta++;
                    piketFituara += points;
                }

                const alternatives = {
                    A: question.AlternativaA,
                    B: question.AlternativaB,
                    C: question.AlternativaC,
                    D: question.AlternativaD
                };

                return {
                    id: question.id,
                    Pyetja: question.Pyetja,
                    AlternativaA: question.AlternativaA,
                    AlternativaB: question.AlternativaB,
                    AlternativaC: question.AlternativaC,
                    AlternativaD: question.AlternativaD,
                    PergjigjjaStudentit: studentAnswer,
                    PergjigjjaSakt: correctAnswer,
                    PergjigjjaSaktTeksti: alternatives[correctAnswer],
                    Piket: points,
                    IsCorrect: isCorrect
                };

            });

            const pasakta = questions.length - sakta;

            // Ruaj rezultatin ne MySQL
            const [result] = await db.execute(
                `INSERT INTO rezultatet
                (
                    student_id,
                    provim_id,
                    Sakta,
                    Pasakta,
                    PiketFituara,
                    PiketTotale,
                    Pergjigjet
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [
                    req.user.id,
                    test.id,
                    sakta,
                    pasakta,
                    piketFituara,
                    piketTotale,
                    JSON.stringify(review)
                ]
            );

            return res.status(201).json({
                success: true,
                message: 'Testi u përfundua me sukses!',
                result: {
                    id: result.insertId,
                    Titulli: test.Titulli,
                    Pershkrimi: test.Pershkrimi,
                    Sakta: sakta,
                    Pasakta: pasakta,
                    TotaliPyetjeve: questions.length,
                    PiketFituara: piketFituara,
                    PiketTotale: piketTotale,
                    review
                }
            });

        } catch (error) {

            console.error('Student submit test error:', error);

            return res.status(500).json({
                success: false,
                message: 'Ndodhi një gabim gjatë ruajtjes së rezultatit!'
            });
        }
    }
);
// ===============================
// NXENESI - GJETJA E TESTIT ME KOD
// ===============================

    function onlyStudent(req, res, next) {
    if (req.user.role !== 'student') {
        return res.status(403).json({
        success: false,
        message: 'Vetëm nxënësit mund ta hapin testin!'
        });
    }

    next();
    }

    app.get(
    '/api/student/test/:code',
    verifyToken,
    onlyStudent,
    async (req, res) => {
        try {
        const kodi = req.params.code.trim().toUpperCase();

        const [tests] = await db.query(
            `SELECT id, KodiProvimit, Titulli, Pershkrimi, Kohezgjatja
            FROM testet
            WHERE UPPER(TRIM(KodiProvimit)) = ?`,
            [kodi]
        );

        if (tests.length === 0) {
            return res.status(404).json({
            success: false,
            message: 'Nuk u gjet testi. Kontrolloni kodin e provimit!'
            });
        }

        const test = tests[0];

        const [questions] = await db.query(
            `SELECT id, Pyetja, AlternativaA, AlternativaB,
                    AlternativaC, AlternativaD, Piket
            FROM pyetjet
            WHERE provim_id = ?`,
            [test.id]
        );

        return res.json({
            success: true,
            test,
            questions
        });

        } catch (error) {
        console.error('Gabim gjatë kërkimit të testit:', error);

        return res.status(500).json({
            success: false,
            message: 'Gabim gjatë kërkimit të testit!'
        });
        }
    }
    );

    // ======================================
// STATISTIKAT E PROFESORIT
// ======================================

    app.get(
    '/api/profesor/statistikat',
    verifyToken,
    onlyProfessor,
    async (req, res) => {
        try {
        const [rezultatet] = await db.query(
            `SELECT
                r.id,
                r.Sakta,
                r.Pasakta,
                r.PiketFituara,
                r.PiketTotale,
                r.created_at,
                s.Emri AS EmriStudentit,
                s.Mbiemri AS MbiemriStudentit,
                t.Titulli AS EmriTestit,
                t.KodiProvimit
            FROM rezultatet r
            INNER JOIN studentet s ON s.id = r.student_id
            INNER JOIN testet t ON t.id = r.provim_id
            WHERE t.profesor_id = ?
            ORDER BY r.created_at DESC`,
            [req.user.id]
        );

        res.json({
            success: true,
            rezultatet
        });

        } catch (error) {
        console.error('Gabim në statistika:', error);

        res.status(500).json({
            success: false,
            message: 'Nuk u arritën të ngarkohen statistikat!'
        });
        }
    }
    );



// ======================================
// EDITIMI I REZULTATIT
// ======================================

    app.put(
    '/api/profesor/statistikat/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {
        try {
        const { Sakta, Pasakta, PiketFituara, PiketTotale } = req.body;

        const sakta = Number(Sakta);
        const pasakta = Number(Pasakta);
        const piketFituara = Number(PiketFituara);
        const piketTotale = Number(PiketTotale);

        if (
            !Number.isInteger(sakta) || sakta < 0 ||
            !Number.isInteger(pasakta) || pasakta < 0 ||
            !Number.isFinite(piketFituara) || piketFituara < 0 ||
            !Number.isFinite(piketTotale) || piketTotale < 0 ||
            piketFituara > piketTotale
        ) {
            return res.status(400).json({
            success: false,
            message: 'Të dhënat e rezultatit nuk janë valide!'
            });
        }

        const [result] = await db.query(
            `UPDATE rezultatet r
            INNER JOIN testet t ON t.id = r.provim_id
            SET r.Sakta = ?,
                r.Pasakta = ?,
                r.PiketFituara = ?,
                r.PiketTotale = ?
            WHERE r.id = ? AND t.profesor_id = ?`,
            [
            sakta,
            pasakta,
            piketFituara,
            piketTotale,
            req.params.id,
            req.user.id
            ]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
            success: false,
            message: 'Rezultati nuk u gjet ose nuk ju takon juve!'
            });
        }

        return res.json({
            success: true,
            message: 'Rezultati u ndryshua me sukses!'
        });

        } catch (error) {
        console.error('Gabim gjatë editimit:', error);

        return res.status(500).json({
            success: false,
            message: 'Gabim gjatë ndryshimit të rezultatit!'
        });
        }
    }
    );


    // ======================================
    // FSHIRJA E REZULTATIT
    // ======================================

    app.delete(
    '/api/profesor/statistikat/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {
        try {
        const [result] = await db.query(
            `DELETE r FROM rezultatet r
            INNER JOIN testet t ON t.id = r.provim_id
            WHERE r.id = ? AND t.profesor_id = ?`,
            [req.params.id, req.user.id]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({
            success: false,
            message: 'Rezultati nuk u gjet ose nuk ju takon juve!'
            });
        }

        return res.json({
            success: true,
            message: 'Rezultati u fshi me sukses!'
        });

        } catch (error) {
        console.error('Gabim gjatë fshirjes:', error);

        return res.status(500).json({
            success: false,
            message: 'Gabim gjatë fshirjes së rezultatit!'
        });
        }
    }
    );


// ==========================================
// EDITIMI I TESTIT
// ==========================================

app.put(
    '/api/testet/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {
        try {
            const testId = Number(req.params.id);

            const { Titulli, Pershkrimi, Kohezgjatja } = req.body;

            const duration = Number(Kohezgjatja);

            if (!Titulli?.trim() || !Pershkrimi?.trim()) {
                return res.status(400).json({
                    success: false,
                    message: 'Plotësoni titullin dhe përshkrimin!'
                });
            }

            if (
                !Number.isInteger(duration) ||
                duration < 1 ||
                duration > 300
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Kohëzgjatja duhet të jetë nga 1 deri në 300 minuta!'
                });
            }

            const [result] = await db.execute(
                `UPDATE testet
                 SET Titulli = ?, Pershkrimi = ?, Kohezgjatja = ?
                 WHERE id = ? AND profesor_id = ?`,
                [
                    Titulli.trim(),
                    Pershkrimi.trim(),
                    duration,
                    testId,
                    req.user.id
                ]
            );

            if (!result.affectedRows) {
                return res.status(404).json({
                    success: false,
                    message: 'Testi nuk u gjet ose nuk ju takon juve!'
                });
            }

            return res.json({
                success: true,
                message: 'Testi u ndryshua me sukses!',
                test: {
                    id: testId,
                    Titulli: Titulli.trim(),
                    Pershkrimi: Pershkrimi.trim(),
                    Kohezgjatja: duration
                }
            });

        } catch (error) {
            console.error('Edit test error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të ndryshohet testi!'
            });
        }
    }
);


// ==========================================
// EDITIMI I PYETJES
// ==========================================

app.put(
    '/api/pyetjet/:id',
    verifyToken,
    onlyProfessor,
    async (req, res) => {
        try {
            const questionId = Number(req.params.id);

            const {
                Pyetja,
                AlternativaA,
                AlternativaB,
                AlternativaC,
                AlternativaD,
                PergjigjjaSakt,
                Piket
            } = req.body;

            const correct = String(PergjigjjaSakt || '').toUpperCase();
            const points = Number(Piket);

            if (
                !Pyetja?.trim() ||
                !AlternativaA?.trim() ||
                !AlternativaB?.trim() ||
                !AlternativaC?.trim() ||
                !AlternativaD?.trim()
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Plotësoni pyetjen dhe të gjitha alternativat!'
                });
            }

            if (!['A', 'B', 'C', 'D'].includes(correct)) {
                return res.status(400).json({
                    success: false,
                    message: 'Zgjidhni përgjigjen e saktë!'
                });
            }

            if (!Number.isInteger(points) || points < 1 || points > 100) {
                return res.status(400).json({
                    success: false,
                    message: 'Pikët duhet të jenë nga 1 deri në 100!'
                });
            }

            const [result] = await db.execute(
                `UPDATE pyetjet p
                 INNER JOIN testet t ON t.id = p.provim_id
                 SET
                    p.Pyetja = ?,
                    p.AlternativaA = ?,
                    p.AlternativaB = ?,
                    p.AlternativaC = ?,
                    p.AlternativaD = ?,
                    p.PergjigjjaSakt = ?,
                    p.Piket = ?
                 WHERE p.id = ? AND t.profesor_id = ?`,
                [
                    Pyetja.trim(),
                    AlternativaA.trim(),
                    AlternativaB.trim(),
                    AlternativaC.trim(),
                    AlternativaD.trim(),
                    correct,
                    String(points),
                    questionId,
                    req.user.id
                ]
            );

            if (!result.affectedRows) {
                return res.status(404).json({
                    success: false,
                    message: 'Pyetja nuk u gjet ose nuk ju takon juve!'
                });
            }

            return res.json({
                success: true,
                message: 'Pyetja u ndryshua me sukses!'
            });

        } catch (error) {
            console.error('Edit question error:', error);

            return res.status(500).json({
                success: false,
                message: 'Nuk mund të ndryshohet pyetja!'
            });
        }
    }
);

// =====================================
// REZULTATET E STUDENTIT TË KYÇUR
// =====================================

app.get('/api/student/rezultatet', verifyToken, onlyStudent, async (req, res) => {
    try {
        const studentId = req.user.id;

        const [results] = await db.query(
            `SELECT
                r.id,
                r.student_id,
                r.provim_id,
                t.Titulli AS EmriTestit,
                r.Sakta,
                r.Pasakta,
                r.PiketFituara,
                r.PiketTotale
            FROM rezultatet r
            INNER JOIN testet t ON t.id = r.provim_id
            WHERE r.student_id = ?
            ORDER BY r.id DESC`,
            [studentId]
        );

        res.status(200).json({
            success: true,
            results
        });

    } catch (error) {
        console.error('Gabim gjatë marrjes së rezultateve:', error);

        res.status(500).json({
            success: false,
            message: 'Nuk mund të merren rezultatet!'
        });
    }
});





// ==========================================
// NISJA E SERVERIT
// ==========================================


console.log('Starting DijaIme server...');
console.log('PORT:', process.env.PORT);

const server = app.listen(PORT, () => {
    console.log(`DijaIme server running on port ${PORT}`);
});

server.on('error', (error) => {
    console.error('SERVER START ERROR:', error);
});

// Testo databazën pasi serveri të jetë nisur.
setTimeout(async () => {
    try {
        await testDatabase();
        console.log('MySQL connected successfully!');
    } catch (error) {
        console.error('MYSQL ERROR:', error.message);
    }
}, 1000);

module.exports = app;

server.on('error', (error) => {
    console.error('SERVER START ERROR:', error);
});

module.exports = app;
